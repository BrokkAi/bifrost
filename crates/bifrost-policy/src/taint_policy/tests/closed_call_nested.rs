//! Real caller-location demand across a certified list call under policy projection.
use super::*;

#[test]
fn ordinary_nested_old_slot_is_available_to_a_caller_location() {
    use super::super::with_composition_taint_engine_for_test;
    use crate::registry::test_registry_for_workspace;
    use crate::taint_compose_provider::{CompositionMemo, PolicyCompositionProvider};
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{
        CallProjectionMasks, HeapSelector, PartialFlowPort, fixpoint::caller_exact_read_location,
        ports::heap_selectors,
    };
    use brokk_bifrost_analysis::analyzer::semantic::*;
    use brokk_bifrost_flow::taint::compose::{
        CallerLocation, ClosedCallTransfer, CompositionBudget, CompositionProvider,
        InteriorObservation, InteriorSeed, InteriorTarget, compose_taint_batch,
    };
    use brokk_bifrost_flow::value_flow::{
        ValueFlowCarrier, ValueFlowObservationPhase, ValueFlowPlanLimits, caller_content_locations,
    };
    use std::collections::HashSet;

    // The test-only source carrier is the native certified slot's exact child.
    // The demand comes from the reader's real call argument and a native
    // field locator, and its origin must independently match that child.
    for (alias, with_barrier) in [(false, false), (false, true), (true, false), (true, true)] {
        let read = if alias {
            "    alias = selected\n    output = reader(alias)\n    observe(output)\n"
        } else {
            "    output = reader(selected)\n    observe(output)\n"
        };
        let source = format!(
            "def reader(value):\n    return value.secret\n\ndef observe(value):\n    pass\n\ndef run(param, first, second):\n    first.secret = param\n    reader(first)\n    items = [first, second]\n    items.append(first)\n    removed = items.pop(0)\n    selected = items[0]\n{read}"
        );
        let project = InlineTestProject::with_language(Language::Python)
            .file("app.py", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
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
        let run = artifact
            .procedures()
            .iter()
            .find(|row| row.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let handle = artifact.procedure_handle(run.id()).unwrap();
        let calls = handle.semantics().call_sites();
        let pop = calls
            .iter()
            .find(|call| {
                handle
                    .semantics()
                    .certified_call(call.id)
                    .is_some_and(|cert| {
                        matches!(
                            cert.form(),
                            ClosedCallTransferForm::RemoveSlot { slot: 0, .. }
                        )
                    })
            })
            .expect("fixture must certify removal of old slot zero");
        let reader = calls
            .iter()
            .rev()
            .nth(1)
            .expect("fixture's penultimate call reads the selected item");
        assert_eq!(reader.arguments.len(), 1);
        let snapshot_outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &handle,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("procedure relations");
        let snapshot = snapshot_outcome
            .available_value()
            .expect("available relations");
        let selectors: HashSet<_> = snapshot
            .relations()
            .iter()
            .filter(|relation| relation.kind == ValueFlowRelationKind::MemoryStore)
            .filter_map(|relation| match &relation.target {
                ValueFlowEndpoint::Location(location) => {
                    heap_selectors(location.path().selectors()).last().cloned()
                }
                _ => None,
            })
            .filter(|selector| matches!(selector, HeapSelector::Field(_)))
            .collect();
        assert_eq!(
            selectors.len(),
            1,
            "fixture must identify its native field structurally: {selectors:#?}"
        );
        let field = selectors.into_iter().next().unwrap();
        let Some(ClosedCallSlots::Available(slots)) = snapshot.closed_call_slots(pop.id) else {
            panic!("certified pop needs canonical slot storage");
        };
        let old_slot = &slots
            .iter()
            .find(|(slot, _)| *slot == 0)
            .expect("slot zero")
            .1;
        let child = caller_exact_read_location(
            &handle,
            old_slot,
            std::slice::from_ref(&field),
            AccessPathTail::Exact,
        )
        .expect("exact child of the certified old slot");
        let actual = handle
            .value_handle(reader.arguments[0].value)
            .expect("reader actual");
        let origins = caller_content_locations(&actual, snapshot, ValueFlowPlanLimits::default());
        assert!(
            origins.locations.iter().any(|origin| {
                caller_exact_read_location(
                    &handle,
                    &origin.location,
                    std::slice::from_ref(&field),
                    AccessPathTail::Exact,
                )
                .as_ref()
                    == Some(&child)
            }),
            "the reader must actually demand the same old-slot child: {origins:#?} child={child:#?}"
        );
        let calibration_reader = calls
            .first()
            .expect("calibration reader before list creation");
        assert_eq!(calibration_reader.arguments.len(), 1);
        let calibration = CallerLocation {
            call: calibration_reader.id,
            actual: PartialFlowPort::CallArgument {
                call: calibration_reader.id,
                ordinal: 0,
            },
            selectors: vec![field.clone()].into_boxed_slice(),
            tail: AccessPathTail::Exact,
        };
        let location = CallerLocation {
            call: reader.id,
            actual: PartialFlowPort::CallArgument {
                call: reader.id,
                ordinal: 0,
            },
            selectors: vec![field].into_boxed_slice(),
            tail: AccessPathTail::Exact,
        };
        let policy_text = r#"(policy :schema-version 1 :id "test.nested-slot" :name "nested slot" :message "observed" :severity warning
          :analysis (analysis :type taint :mode may :call-modeling (call-modeling :unmodeled paranoid)
            :sources (endpoint-set :entries [(source :id input :display-name "controlled child" :categories [input.test] :selector (rql :schema-version 1 (language python (call :callee (name "pop")))) :bind receiver :labels [untrusted])])
            :sinks (endpoint-set :entries [(sink :id output :display-name "output" :categories [data.test] :selector (rql :schema-version 1 (language python (call :callee (name "observe")))) :dangerous-operand (argument :index 0) :accepts [untrusted])])
            :external-models (endpoint-set :entries [(external-model :id pop-model :selector (rql :schema-version 1 (language python (call :callee (name "pop")))) :transfers [(transfer :from receiver :to return-value :labels [untrusted] :effect propagate)])])))"#;
        let policy_text = if with_barrier {
            policy_text.replacen(":sources", r#":barriers (endpoint-set :entries [(barrier :id boolean :value-type (intrinsic bool))]) :sources"#, 1)
        } else {
            policy_text.to_owned()
        };
        let mut registry = test_registry_for_workspace(project.root());
        let policy = registry
            .register_policy_bytes(
                PolicySourceIdentity::new("test:nested-slot.rqlp"),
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
            panic!("expected one policy root")
        };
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
        .with_test_location_source((handle.exact_identity(), pop.id), child.clone());
        let bound = provider
            .endpoints(
                &handle.durable_key(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("controlled source binding");
        assert!(
            bound
                .sources
                .iter()
                .any(|source| source.point.id() == pop.point
                    && source.phase == ValueFlowObservationPhase::BeforeEffects
                    && source.carrier == ValueFlowCarrier::Location(Box::new(child.clone()))),
            "controlled source must bind the independently certified child at this pop point"
        );
        let scalar = provider
            .partial_flows(
                &handle.durable_key(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        let decision = provider
            .resolve_closed_call(
                &(handle.durable_key(), pop.id),
                &scalar,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            matches!(decision.transfer, ClosedCallTransfer::Ordinary),
            "curated pop must retain the ordinary decision"
        );
        assert!(
            decision.model.is_some(),
            "the curated model must actually be selected"
        );
        let ordinary: HashSet<_> = handle
            .semantics()
            .certified_calls()
            .iter()
            .map(|row| row.call())
            .collect();
        assert!(ordinary.contains(&pop.id));
        let calibration_products = provider
            .projected_interior_flows_for_calls(
                &handle.durable_key(),
                &[InteriorSeed::Port(PartialFlowPort::Parameter {
                    ordinal: 0,
                })],
                &[InteriorObservation::Location(calibration)],
                true,
                CallProjectionMasks {
                    ordinary: Some(&ordinary),
                },
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("ordinary calibration projection");
        assert!(
            calibration_products
                .partitions
                .iter()
                .flat_map(|(_, product)| &product.flows)
                .any(|flow| flow.target == InteriorTarget::Observation(0)),
            "param must reach first.secret in the same ordinary provider before any list call: {:#?}",
            calibration_products.partitions
        );
        let products = provider
            .projected_interior_flows_for_calls(
                &handle.durable_key(),
                &[InteriorSeed::Source {
                    point: pop.point,
                    phase: ValueFlowObservationPhase::BeforeEffects,
                    carrier: ValueFlowCarrier::Location(Box::new(child.clone())),
                    selected_entry: None,
                }],
                &[InteriorObservation::Location(location)],
                true,
                CallProjectionMasks {
                    ordinary: Some(&ordinary),
                },
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap();
        assert!(
            !products.refused,
            "policy memory admitted the ordinary projection"
        );
        let flows = products
            .partitions
            .iter()
            .flat_map(|(_, result)| &result.flows)
            .filter(|flow| flow.target == InteriorTarget::Observation(0))
            .collect::<Vec<_>>();
        assert!(
            !flows.is_empty(),
            "old nested slot must reach the real caller-location demand; alias={alias} partitions={:#?}",
            products.partitions
        );
        assert!(
            flows.iter().any(|flow| flow.witness.is_some()),
            "requested witness must be recorded"
        );
        // Compare the same source, target, selected model and provider with
        // the pre-R9 all-ordinary projection; no callee/object alias is invented.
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
        )
        .with_test_location_source((handle.exact_identity(), pop.id), child.clone())
        .with_test_force_ordinary();
        let mut control_budget = SemanticBudget::default();
        let baseline = compose_taint_batch(
            plan,
            &control,
            CompositionBudget {
                max_procedures: 64,
                max_hops: 4096,
                max_callers_per_procedure: 64,
            },
            &mut SemanticRequest::new(&mut control_budget, &cancellation),
        )
        .expect("same-fixture all-ordinary control");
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
        .expect("the ordinary member query must finish");
        let reader_row = artifact
            .procedures()
            .iter()
            .find(|row| row.locator().declaration().last_segment_name() == Some("reader"))
            .expect("reader procedure");
        let reader_procedure = artifact.procedure_handle(reader_row.id()).unwrap();
        let (reader_dispatch, _) = provider
            .dispatch(
                &(handle.durable_key(), reader.id),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("real reader dispatch");
        let bound_reader = reader_dispatch.candidates.iter().any(|candidate| {
            candidate.procedure == reader_procedure.durable_key()
                && candidate.arguments.iter().any(|(actual, formal)| {
                    *actual
                        == PartialFlowPort::CallArgument {
                            call: reader.id,
                            ordinal: 0,
                        }
                        && *formal == PartialFlowPort::Parameter { ordinal: 0 }
                })
        });
        let reader_head = provider
            .partial_flows(
                &reader_procedure.durable_key(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("real reader partial-flow head");
        let member_return = reader_head.flows.iter().any(|flow| {
            matches!(&reader_head.ports[flow.from.index()], PartialFlowPort::Heap { root, selectors, .. }
                if **root == PartialFlowPort::Parameter { ordinal: 0 } && selectors.iter().any(|selector| matches!(selector, HeapSelector::Field(_))))
                && reader_head.ports[flow.to.index()] == PartialFlowPort::NormalReturn
        });
        eprintln!(
            "nested ordinary calibration alias={alias} barrier={with_barrier} reader_bound={bound_reader} member_return={member_return} baseline_findings={} r9_findings={}",
            baseline.report.findings().len(),
            outcome.report.findings().len()
        );
        assert!(
            outcome.report.findings().len() >= baseline.report.findings().len(),
            "R9 must not lose a real finding present in the same all-ordinary control; baseline={baseline:#?} r9={outcome:#?}"
        );
        if outcome.report.findings().is_empty() {
            use brokk_bifrost_flow::taint::compose::IncompleteCause;
            assert!(
                baseline
                    .incompleteness
                    .iter()
                    .any(|gap| gap.cause() == IncompleteCause::Content),
                "unavailable all-ordinary callee path must remain incomplete: {baseline:#?}"
            );
            assert!(
                outcome
                    .incompleteness
                    .iter()
                    .any(|gap| gap.cause() == IncompleteCause::Content),
                "R9 must report missing cross-callee content rather than complete absence: {outcome:#?}"
            );
            continue;
        }
        let finding = &outcome.report.findings()[0];
        let witnesses = finding
            .origins()
            .evidence()
            .iter()
            .flat_map(|entry| entry.witnesses())
            .collect::<Vec<_>>();
        assert!(
            !witnesses.is_empty(),
            "member finding needs a reconstructed SummaryWitness: {outcome:#?}"
        );
        assert!(
            witnesses
                .iter()
                .any(|witness| witness.steps().iter().any(|step| {
                    step.origin().is_some_and(|site| {
                        site.id() == pop.id
                            && site.procedure().durable_key() == handle.durable_key()
                    }) || (step.source().procedure().durable_key() == handle.durable_key()
                        && step.source().id() == pop.point
                        && step.target().is_some())
                })),
            "the real witness must cross the same certified pop: {witnesses:#?}"
        );
        if with_barrier {
            assert!(
                outcome
                    .barrier_notes
                    .iter()
                    .flat_map(|notes| &notes.checks)
                    .any(|check| {
                        matches!(
                            check.decision,
                            ValueTypeBarrierDecision::Undecided(
                                ValueTypeBarrierReason::UnsupportedLanguage
                            )
                        )
                    }),
                "unsupported Python type evidence must remain unknown rather than proven blocked: {outcome:#?}"
            );
            assert!(
                outcome.stats.strict_replays > 0 && !outcome.barrier_pairs.is_empty(),
                "unknown evidence must be examined in an actual strict/lenient refinement: {outcome:#?}"
            );
        }
        assert!(provider.failure().is_none());
    }
}
