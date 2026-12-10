//! A named selection refusal belongs only to a reached certified occurrence.
use super::*;

#[test]
fn sibling_certificate_refuses_only_when_reached() {
    use super::super::with_composition_taint_engine_for_test;
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallProjectionMasks;
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, RequestMemoryBudget};
    use brokk_bifrost_flow::taint::compose::{
        CompositionBudget, CompositionProvider, compose_taint_batch,
    };
    use std::collections::HashSet;

    for reached in [false, true] {
        let source = if reached {
            "def mark(value):\n    return value\n\ndef observe(value):\n    pass\n\ndef run(param, choice):\n    tainted = mark(param)\n    result = None\n    if choice:\n        values = []\n        values.append(tainted)\n        values.append('safe')\n        result = values.pop(0)\n        observe(result)\n    else:\n        clean = 'fixed'\n"
        } else {
            "def mark(value):\n    return value\n\ndef observe(value):\n    pass\n\ndef run(param, choice):\n    result = None\n    if choice:\n        values = []\n        values.append(param)\n        values.append('safe')\n        result = values.pop(0)\n    else:\n        selected = mark(param)\n        observe(selected)\n"
        };
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        crate::test_support::ensure_test_semantic_ir(&workspace);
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
        // Inject at the first certified occurrence, an append in the guarded arm.
        let call = root
            .semantics()
            .call_sites()
            .iter()
            .find(|site| {
                closed_call_transfer(
                    root.semantics().certified_call(site.id),
                    CallContinuationKind::Normal,
                )
                .is_some()
            })
            .expect("guarded branch must contain an exact certified occurrence");
        let call = root.call_site_handle(call.id).unwrap().durable_key();
        let procedure = root.durable_key();
        let policy_text = r#"(policy :schema-version 1 :id "test.frontier-refusal" :name "frontier refusal" :message "observed" :severity warning
          :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled paranoid)
            :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.test] :selector (rql :schema-version 1 (language python (call :callee (name "mark")))) :bind return-value :labels [untrusted])])
            :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
        let mut registry = test_registry_for_workspace(project.root());
        let policy = registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:frontier-refusal.rqlp"),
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
        let [root] = roots.as_slice() else {
            panic!("expected one root")
        };
        let plan = root.plan.analysis();
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let exceeded = SemanticBudgetExceeded::new(SemanticBudgetDimension::ALL[0], 17, 18);
        let request_memory = RequestMemoryBudget::new(128 * 1024 * 1024);
        let policy_memory =
            ExecutionMemoryBudget::new(128 * 1024 * 1024, Some(request_memory.clone()));
        let _scope = crate::evaluator::PolicyMemoryScope::install(policy_memory.clone());
        let control_operational = if !reached {
            let control_cache = DiscoveryMaterializationCache::default();
            let control_memo = CompositionMemo::default();
            let control = PolicyCompositionProvider::new(
                &workspace,
                SemanticExecutionBudget::new(usize::MAX),
                &control_cache,
                plan,
                &root.external_models,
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
                &control_memo,
            );
            let mut control_budget = SemanticBudget::default();
            let control_outcome = compose_taint_batch(
                plan,
                &control,
                CompositionBudget {
                    max_procedures: 64,
                    max_hops: 4096,
                    max_callers_per_procedure: 64,
                },
                &mut SemanticRequest::new(&mut control_budget, &cancellation),
            )
            .expect("the identical no-fault control must finish");
            assert_eq!(
                control_outcome.report.findings().len(),
                1,
                "{control_outcome:#?}"
            );
            assert!(!control_memo.dispatch_calls_for_test().contains(&call));
            Some(
                control_outcome
                    .incompleteness
                    .into_iter()
                    .filter(|gap| {
                        matches!(
                            gap.cause(),
                            brokk_bifrost_flow::taint::compose::IncompleteCause::Operational(_)
                        )
                    })
                    .collect::<HashSet<_>>(),
            )
        } else {
            None
        };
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
        .with_test_call_refusal(call.clone(), exceeded);
        if !reached {
            let sites = HashSet::from([call.1]);
            let mut request = SemanticRequest::new(&mut semantic_budget, &cancellation);
            let exact = provider
                .projected_partial_flows_for_calls(
                    &procedure,
                    CallProjectionMasks::default(),
                    &mut request,
                )
                .unwrap();
            assert!(!exact.refused);
            let one_live = policy_memory.local_live_bytes();
            let ordinary = provider
                .projected_partial_flows_for_calls(
                    &procedure,
                    CallProjectionMasks {
                        ordinary: Some(&sites),
                    },
                    &mut request,
                )
                .unwrap();
            assert!(!ordinary.refused);
            let both_live = policy_memory.local_live_bytes();
            assert!(
                both_live > one_live,
                "both masks retain separately charged heads"
            );
            assert!(policy_memory.local_peak_bytes() >= both_live);
            assert!(
                request_memory.live_bytes() >= both_live,
                "the policy charge reaches the request budget"
            );
            drop(ordinary);
            assert!(policy_memory.local_live_bytes() < both_live);
            drop(exact);
            assert!(policy_memory.local_live_bytes() < one_live);
        }
        let outcome = compose_taint_batch(
            plan,
            &provider,
            CompositionBudget {
                max_procedures: 64,
                max_hops: 4096,
                max_callers_per_procedure: 64,
            },
            &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
        );
        if reached {
            assert_eq!(provider.test_call_consults(), 1);
            let stop = provider
                .discovery_stop()
                .expect("reached named budget refusal");
            assert_eq!(stop.operation, "closed-call model selection");
            let lane = stop.lane.expect("named semantic budget lane");
            assert_eq!(lane.limit, 17);
            assert_eq!(lane.dimension, exceeded.dimension().label());
            assert!(
                outcome.is_err()
                    || outcome
                        .as_ref()
                        .is_ok_and(|outcome| !outcome.incompleteness.is_empty())
            );
        } else {
            assert_eq!(provider.test_call_consults(), 0);
            assert!(provider.discovery_stop().is_none());
            let outcome = outcome.expect("unreached call cannot stop local result");
            assert_eq!(outcome.report.findings().len(), 1, "{outcome:#?}");
            let operational = outcome
                .incompleteness
                .into_iter()
                .filter(|gap| {
                    matches!(
                        gap.cause(),
                        brokk_bifrost_flow::taint::compose::IncompleteCause::Operational(_)
                    )
                })
                .collect::<HashSet<_>>();
            assert_eq!(
                operational,
                control_operational.expect("no-fault control"),
                "unreached refusal must add no operational reason"
            );
        }
    }
}

/// A real policy fixture with a certified list call and a separate relay path.
/// The reached case puts the sink behind the certified call; the sibling case
/// puts it in the opposite branch so its call must never be consulted.
fn exercise_receipt_pressure(reached: bool) {
    use super::super::with_composition_taint_engine_for_test;
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallProjectionMasks;
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_core::execution_memory_budget::{ExecutionMemoryBudget, RequestMemoryBudget};
    use brokk_bifrost_flow::taint::compose::{
        BudgetLane, ClosedCallCandidates, CompositionBudget, CompositionProvider,
        HeadReplayFailure, HeadReplayReceipt, IncompleteCause, OperationalCause,
        compose_taint_batch,
    };

    let source = if reached {
        "def relay(value):\n    return value\n\ndef observe(value):\n    pass\n\ndef run(param):\n    values = [param, param]\n    selected = values.pop()\n    observe(selected)\n"
    } else {
        "def relay(value):\n    return value\n\ndef observe(value):\n    pass\n\ndef run(param, choice):\n    if choice:\n        values = []\n        values.append('safe')\n    else:\n        selected = relay(param)\n        observe(selected)\n"
    };
    let project = InlineTestProject::with_language(Language::Python)
        .file("app.py", source)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig {
        parallelism: Some(1),
        ..AnalyzerConfig::default()
    });
    crate::test_support::ensure_test_semantic_ir(&workspace);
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
    let procedure = artifact.procedure_handle(row.id()).unwrap();
    let certified = procedure
        .semantics()
        .call_sites()
        .iter()
        .find(|site| {
            closed_call_transfer(
                procedure.semantics().certified_call(site.id),
                CallContinuationKind::Normal,
            )
            .is_some()
        })
        .expect("fixture has a certified list call");
    let call = procedure
        .call_site_handle(certified.id)
        .unwrap()
        .durable_key();
    let procedure_key = procedure.durable_key();
    let text = r#"(policy :schema-version 1 :id "test.receipt-pressure" :name "receipt pressure" :message "observed" :severity warning
      :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled paranoid)
        :sources (endpoint-set :entries [(source :id input :display-name "input" :categories [input.test] :selector (rql :schema-version 1 (language python (parameter :name "param"))) :bind matched-value :labels [untrusted])])
        :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])))"#;
    let mut registry = test_registry_for_workspace(project.root());
    let policy = registry
        .register_policy_bytes(
            PolicySourceIdentity::new("test:receipt-pressure.rqlp"),
            text.as_bytes(),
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
    let [root] = roots.as_slice() else {
        panic!("expected one root")
    };
    let plan = root.plan.analysis();
    let solve_budget = CompositionBudget {
        max_procedures: 64,
        max_hops: 4096,
        max_callers_per_procedure: 64,
    };
    macro_rules! provider {
        ($cache:expr, $memo:expr) => {
            PolicyCompositionProvider::new(
                &workspace,
                SemanticExecutionBudget::new(usize::MAX),
                $cache,
                plan,
                &root.external_models,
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
                $memo,
            )
        };
    }

    // An ample independent run calibrates the actual policy peak and proves the
    // control path and its witness before a tighter budget is selected.
    let (control, calibrated_cap) = {
        let request_memory = RequestMemoryBudget::new(64 * 1024 * 1024);
        let memory = ExecutionMemoryBudget::new(64 * 1024 * 1024, Some(request_memory));
        let _scope = crate::evaluator::PolicyMemoryScope::install(memory.clone());
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let provider = provider!(&cache, &memo);
        let mut budget = SemanticBudget::default();
        let outcome = compose_taint_batch(
            plan,
            &provider,
            solve_budget,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("ample control completes");
        assert_eq!(outcome.report.findings().len(), 1, "{outcome:#?}");
        if reached {
            assert!(
                memo.dispatch_calls_for_test().contains(&call),
                "search actually reaches the certified call"
            );
        } else {
            assert!(
                !memo.dispatch_calls_for_test().contains(&call),
                "the unrelated certified branch is not consulted"
            );
        }
        let finding = &outcome.report.findings()[0];
        assert!(
            finding
                .origins()
                .evidence()
                .iter()
                .any(|origin| !origin.witnesses().is_empty()),
            "the ample control has actual witness evidence: {outcome:#?}"
        );
        let peak = memory.local_peak_bytes();
        assert!(peak > 0, "control exercises the real policy memory account");
        let calibrated = peak
            .checked_mul(2)
            .and_then(|value| value.checked_add(4096))
            .expect("test cap fits");
        (outcome, calibrated)
    };

    let calibrated_control = {
        let request_memory = RequestMemoryBudget::new(calibrated_cap);
        let memory = ExecutionMemoryBudget::new(calibrated_cap, Some(request_memory));
        let _scope = crate::evaluator::PolicyMemoryScope::install(memory);
        let cache = DiscoveryMaterializationCache::default();
        let memo = CompositionMemo::default();
        let provider = provider!(&cache, &memo);
        let mut budget = SemanticBudget::default();
        let outcome = compose_taint_batch(
            plan,
            &provider,
            solve_budget,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("calibrated control fits the same cap as the refusal run");
        assert_eq!(
            outcome.report.findings().len(),
            control.report.findings().len()
        );
        assert!(
            outcome.report.findings()[0]
                .origins()
                .evidence()
                .iter()
                .any(|origin| !origin.witnesses().is_empty()),
            "the calibrated success path retains a witness: {outcome:#?}"
        );
        if reached {
            assert!(
                memo.dispatch_calls_for_test().contains(&call),
                "the calibrated search reaches the certified call"
            );
            assert!(
                provider
                    .first_closed_decision_live_receipts_for_test()
                    .is_some_and(|count| count > 0),
                "a real unpinned receipt existed before the reached decision"
            );
            assert_eq!(provider.first_closed_decision_exact_for_test(), Some(true));
        } else {
            assert!(
                provider
                    .first_closed_decision_live_receipts_for_test()
                    .is_none(),
                "an unrelated certified sibling must not be consulted"
            );
        }
        outcome
    };

    // Receipt refusal is optional: it cannot erase the lenient finding or turn
    // into a content gap. Reusing the actual run memo under ample budget must
    // rebuild evidence rather than persist the budget-degraded answer.
    let shared_memo = CompositionMemo::default();
    let low = {
        let request_memory = RequestMemoryBudget::new(calibrated_cap);
        let memory = ExecutionMemoryBudget::new(calibrated_cap, Some(request_memory));
        let _scope = crate::evaluator::PolicyMemoryScope::install(memory);
        let cache = DiscoveryMaterializationCache::default();
        let provider = provider!(&cache, &shared_memo);
        provider.refuse_head_receipts_for_test();
        let mut budget = SemanticBudget::default();
        let outcome = compose_taint_batch(
            plan,
            &provider,
            solve_budget,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("optional refusal keeps the query answer");
        let (refused_attempts, refused_consults) = provider.refused_receipt_counts_for_test();
        assert!(refused_attempts > 0, "the test actually refused a receipt");
        if reached {
            assert_eq!(provider.first_closed_decision_exact_for_test(), Some(true));
            assert_eq!(
                refused_consults, 0,
                "the exact witness did not consult a refused head receipt"
            );
        } else {
            assert!(
                refused_consults > 0,
                "the sibling witness consumed a refused receipt"
            );
        }
        assert_eq!(
            outcome.report.findings().len(),
            control.report.findings().len()
        );
        assert_eq!(
            outcome.report.findings().len(),
            calibrated_control.report.findings().len()
        );
        assert_eq!(
            outcome.report.findings()[0].sink(),
            control.report.findings()[0].sink()
        );
        assert_eq!(
            outcome.report.findings()[0].classes(),
            control.report.findings()[0].classes()
        );
        assert_eq!(
            outcome.report.findings()[0].origins().origins(),
            control.report.findings()[0].origins().origins(),
            "receipt pressure must preserve actual source occurrences"
        );
        let has_budget_gap = outcome
            .incompleteness
            .iter()
            .chain(&outcome.finding_incompleteness)
            .any(|gap| {
                matches!(
                    gap.cause(),
                    IncompleteCause::Operational(OperationalCause::Budget(BudgetLane::Semantic))
                )
            });
        if reached {
            // A directly reconstructible exact-call witness need not consume
            // the refused head receipt. Check actual evidence rather than
            // treating an unused refusal as a query failure.
            assert!(
                outcome.report.findings()[0]
                    .origins()
                    .evidence()
                    .iter()
                    .flat_map(|origin| origin.witnesses())
                    .any(|witness| witness.steps().iter().any(|step| {
                        step.origin()
                            .is_some_and(|origin| origin.durable_key() == call)
                    })),
                "reached-call witness must include the certified occurrence: {outcome:#?}"
            );
            assert!(
                !has_budget_gap,
                "unused refusal adds no budget gap: {outcome:#?}"
            );
        } else {
            assert!(
                outcome.report.findings()[0].origins().witness_unavailable(),
                "refused witness is explicit: {outcome:#?}"
            );
            assert!(
                has_budget_gap,
                "receipt refusal remains an operational budget cause: {outcome:#?}"
            );
        }
        outcome
    };
    let warm = {
        let request_memory = RequestMemoryBudget::new(calibrated_cap);
        let memory = ExecutionMemoryBudget::new(calibrated_cap, Some(request_memory));
        let _scope = crate::evaluator::PolicyMemoryScope::install(memory);
        let cache = DiscoveryMaterializationCache::default();
        let provider = provider!(&cache, &shared_memo);
        let mut budget = SemanticBudget::default();
        compose_taint_batch(
            plan,
            &provider,
            solve_budget,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("ample reuse completes")
    };
    assert_eq!(
        warm.report.findings().len(),
        control.report.findings().len()
    );
    assert_eq!(
        warm.report.findings()[0].sink(),
        low.report.findings()[0].sink()
    );
    assert_eq!(
        warm.report.findings()[0].classes(),
        low.report.findings()[0].classes()
    );
    assert!(
        warm.report.findings()[0]
            .origins()
            .evidence()
            .iter()
            .any(|origin| !origin.witnesses().is_empty()),
        "ample shared-memo rerun restores a real witness: {warm:#?}"
    );
    if !reached {
        assert!(
            !shared_memo.dispatch_calls_for_test().contains(&call),
            "receipt eviction and shared-memo reuse cannot consult the sibling"
        );
    }

    if !reached {
        // These are separate direct reservation controls. The end-to-end
        // search above independently checks the actual reached/sibling paths.
        for (shared_limited, decision_pressure) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            let (local_cap, request_cap) = if shared_limited {
                (64 * 1024 * 1024, 8 * 1024 * 1024)
            } else {
                (8 * 1024 * 1024, 64 * 1024 * 1024)
            };
            let request_memory = RequestMemoryBudget::new(request_cap);
            let memory = ExecutionMemoryBudget::new(local_cap, Some(request_memory));
            let _scope = crate::evaluator::PolicyMemoryScope::install(memory.clone());
            let memo = CompositionMemo::default();
            let mut budget = SemanticBudget::default();
            let mut request = SemanticRequest::new(&mut budget, &cancellation);

            {
                let recovery_cache = DiscoveryMaterializationCache::default();
                let recovery = provider!(&recovery_cache, &memo);
                recovery.set_test_refuse_head_receipts(true);
                let refused = recovery
                    .projected_partial_flows(&procedure_key, &mut request)
                    .unwrap();
                assert_eq!(
                    refused[0].1.outcome,
                    brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowOutcome::Complete,
                    "the test must exercise an otherwise cacheable complete head"
                );
                assert_eq!(refused[0].3, HeadReplayReceipt::BUDGET_REFUSED);
                recovery.set_test_refuse_head_receipts(false);
                let recovered = recovery
                    .projected_partial_flows(&procedure_key, &mut request)
                    .unwrap()[0]
                    .3;
                assert!(
                    recovered.index().is_some(),
                    "a budget-degraded head must not be persisted"
                );
                assert_eq!(recovery.head_replay_failure(recovered), None);
            }

            let cache = DiscoveryMaterializationCache::default();
            let provider = provider!(&cache, &memo);

            let products = provider
                .projected_partial_flows_for_calls(
                    &procedure_key,
                    CallProjectionMasks::default(),
                    &mut request,
                )
                .unwrap();
            assert!(!products.refused);
            let old = products.partitions.first().expect("head partition").3;
            let head = products.baseline.as_ref().expect("head baseline").clone();
            drop(products);
            assert!(old.index().is_some());
            assert_eq!(provider.head_replay_failure(old), None);
            assert_eq!(
                provider.head_replay_failure(HeadReplayReceipt::UNAVAILABLE),
                Some(HeadReplayFailure::Content)
            );
            assert_eq!(
                provider.head_replay_failure(HeadReplayReceipt::BUDGET_REFUSED),
                Some(HeadReplayFailure::Budget)
            );

            let decision = if decision_pressure {
                Some(
                    provider
                        .resolve_closed_call(&call, &head, &mut request)
                        .expect("real call decision"),
                )
            } else {
                None
            };
            let mut reserve_required = || -> Option<Box<dyn std::any::Any + Send + Sync>> {
                if let Some(decision) = &decision {
                    provider.reserve_call_decision(decision, 0)
                } else {
                    let inventory = provider
                        .closed_call_candidates(&procedure_key, &mut request)
                        .ok()?;
                    matches!(&inventory, ClosedCallCandidates::Available { .. })
                        .then(|| Box::new(inventory) as Box<dyn std::any::Any + Send + Sync>)
                }
            };
            let before = memory.local_live_bytes();
            let probe = reserve_required().expect("real required reservation succeeds when ample");
            let required = memory
                .local_live_bytes()
                .checked_sub(before)
                .expect("required charge");
            assert!(required > 1, "the actual mandatory charge is measurable");
            drop(probe);
            let available = memory.available_optional_bytes();
            let filler_bytes = available
                .checked_sub(required - 1)
                .expect("ample calibrated capacity");
            let filler = memory
                .try_reserve_optional(filler_bytes)
                .expect("leave less than one inventory charge");
            let inventory = reserve_required().unwrap_or_else(|| panic!(
                "required reservation must reclaim optional receipt under shared_limited={shared_limited}, decision_pressure={decision_pressure}"
            ));
            assert_eq!(
                provider.head_replay_failure(old),
                Some(HeadReplayFailure::Budget)
            );
            drop(inventory);
            drop(filler);
            let later = provider
                .projected_partial_flows_for_calls(
                    &procedure_key,
                    CallProjectionMasks::default(),
                    &mut request,
                )
                .unwrap();
            let new = later.partitions.first().expect("new head partition").3;
            assert_ne!(new, old, "evicted IDs must never alias later heads");
            assert_eq!(provider.head_replay_failure(new), None);
            assert_eq!(
                provider.head_replay_failure(old),
                Some(HeadReplayFailure::Budget)
            );
            drop(later);

            let pin = provider
                .pin_head_receipt_for_test(new)
                .expect("a live receipt can be pinned for replay");
            let available = memory.available_optional_bytes();
            let filler_bytes = available
                .checked_sub(required - 1)
                .expect("room for the pinned pressure control");
            let filler = memory
                .try_reserve_optional(filler_bytes)
                .expect("fill the remaining budget around the pin");
            // This attempt must invoke reclaim. It may remain refused while a
            // replay pins the receipt; either way, the pin must stay charged.
            let attempted = if let Some(decision) = &decision {
                provider.reserve_call_decision(decision, 0)
            } else {
                let inventory = provider
                    .closed_call_candidates(&procedure_key, &mut request)
                    .unwrap();
                matches!(&inventory, ClosedCallCandidates::Available { .. })
                    .then(|| Box::new(inventory) as Box<dyn std::any::Any + Send + Sync>)
            };
            drop(attempted);
            assert_eq!(
                provider.head_replay_failure(new),
                Some(HeadReplayFailure::Budget)
            );
            let with_pin = memory.local_live_bytes();
            drop(pin);
            assert!(
                memory.local_live_bytes() < with_pin,
                "an in-flight selection remains funded until its final pin drops"
            );
            drop(filler);
            let latest = provider
                .projected_partial_flows_for_calls(
                    &procedure_key,
                    CallProjectionMasks::default(),
                    &mut request,
                )
                .unwrap();
            let latest_receipt = latest.partitions.first().expect("third head partition").3;
            assert_ne!(latest_receipt, new, "a retired pinned ID cannot alias");
            assert_ne!(latest_receipt, old, "the first retired ID cannot alias");
            assert_eq!(provider.head_replay_failure(latest_receipt), None);
            drop(latest);

            if !decision_pressure {
                let after_eviction =
                    compose_taint_batch(plan, &provider, solve_budget, &mut request)
                        .expect("an unrelated receipt eviction cannot stop the query");
                assert_eq!(
                    after_eviction.report.findings().len(),
                    control.report.findings().len()
                );
                assert_eq!(
                    after_eviction.report.findings()[0].sink(),
                    control.report.findings()[0].sink()
                );
                assert_eq!(
                    after_eviction.report.findings()[0].classes(),
                    control.report.findings()[0].classes()
                );
                assert!(
                    !memo.dispatch_calls_for_test().contains(&call),
                    "the evicted receipt cannot cause consultation of the unrelated sibling"
                );
                let has_budget = |outcome: &brokk_bifrost_flow::taint::compose::ComposeOutcome| {
                    outcome
                        .incompleteness
                        .iter()
                        .chain(&outcome.finding_incompleteness)
                        .any(|gap| {
                            matches!(
                                gap.cause(),
                                IncompleteCause::Operational(OperationalCause::Budget(_))
                            )
                        })
                };
                assert_eq!(
                    has_budget(&after_eviction),
                    has_budget(&control),
                    "an eviction on the unrelated branch adds no operational budget gap"
                );
            }
        }
    }
}

#[test]
fn reached_certified_call_receipt_budget_preserves_finding_and_recovers() {
    exercise_receipt_pressure(true);
}

#[test]
fn unrelated_certified_branch_receipts_are_reclaimable() {
    exercise_receipt_pressure(false);
}
