pub use brokk_bifrost_flow_lib::value_flow::plan::*;

#[cfg(test)]
mod tests {
    #[derive(Default)]
    struct HashTrace(Vec<u8>);

    impl Hasher for HashTrace {
        fn finish(&self) -> u64 {
            0
        }

        fn write(&mut self, bytes: &[u8]) {
            self.0.extend_from_slice(bytes);
        }
    }

    use crate::analyzer::AnalyzerConfig;
    use brokk_bifrost_flow_api::ordering::compare_call_sites as compare_calls;
    use std::{
        cmp::Ordering,
        hash::{Hash, Hasher},
    };

    use super::*;
    use crate::analyzer::semantic::*;
    use crate::dataflow::*;
    use crate::hash::{HashMap, HashSet};
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::*;
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;
    fn value_flow_plan_from_source(source: &str) -> ValueFlowPlan {
        let project = InlineTestProject::with_language(Language::Go)
            .file("flow.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .expect("fixture declares run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");

        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture value-flow snapshot materializes");
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome
            .available_value()
            .cloned()
            .expect("fixture value-flow snapshot remains available");
        ValueFlowPlan::try_new(
            root,
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("fixture value-flow plan")
    }
    struct CallLocationFixture {
        _project: crate::inline_project::BuiltInlineTestProject,
        workspace: brokk_bifrost_analysis::analyzer::WorkspaceAnalyzer,
        procedures: Vec<ProcedureHandle>,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<CallBindings>,
    }
    fn call_location_fixture(
        source: &str,
        names: &[&str],
        edges: &[(usize, usize, usize)],
    ) -> CallLocationFixture {
        use crate::value_flow::{ValueFlowCache, ValueFlowProvider, WorkspaceValueFlowProvider};
        use brokk_bifrost_analysis::analyzer::semantic::{DispatchCandidate, DispatchResult};

        let project = InlineTestProject::with_language(Language::Java)
            .file("Holder.java", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("Holder.java"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics")
            .available_value()
            .cloned()
            .expect("fixture artifact");
        let procedures = names
            .iter()
            .map(|name| {
                artifact
                    .procedures()
                    .iter()
                    .find(|procedure| {
                        procedure.locator().declaration().last_segment_name() == Some(*name)
                    })
                    .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                    .expect("fixture procedure")
            })
            .collect::<Vec<_>>();
        let context = OracleCallContext::empty();
        let limits = OracleLimits::default();
        let provider = WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default());
        let snapshots = procedures
            .iter()
            .map(|procedure| {
                let outcome = provider
                    .procedure_snapshot(
                        procedure,
                        &context,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .expect("structured snapshot");
                ValueFlowInput::new(
                    outcome
                        .available_value()
                        .cloned()
                        .expect("snapshot payload"),
                    SemanticInputStatus::from_outcome(&outcome),
                )
            })
            .collect();
        let bindings = edges
            .iter()
            .map(|&(caller, ordinal, callee)| {
                let caller = &procedures[caller];
                let call = caller
                    .call_site_handle(caller.semantics().call_sites()[ordinal].id)
                    .expect("fixture call");
                // Control dispatch enumeration while retaining real handles,
                // call-scoped provenance and structured binding construction.
                let mut candidates = [DispatchCandidate::new(
                    procedures[callee].clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                    [],
                    limits,
                )
                .expect("controlled dispatch candidate")];
                brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::attach_dispatch_provenance(
                    &call,
                    &mut candidates,
                    &mut [],
                    None,
                    None,
                    limits,
                )
                .expect("call-scoped candidate evidence");
                let dispatch = DispatchResult::new(
                    &call,
                    candidates.to_vec(),
                    Vec::new(),
                    CandidateCoverage::Exhaustive,
                    limits,
                )
                .expect("validated and sealed dispatch candidates");
                let outcome = provider
                    .call_bindings(
                        &call,
                        &dispatch.candidates()[0],
                        &context,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .expect("structured bindings");
                let binding = outcome.available_value().cloned().expect("binding payload");
                assert_eq!(binding.coverage(), CandidateCoverage::Exhaustive);
                assert!(!binding.context().was_truncated());
                binding
            })
            .collect();
        drop(provider);
        CallLocationFixture {
            _project: project,
            workspace,
            procedures,
            snapshots,
            bindings,
        }
    }
    #[test]
    #[hardwon("#17327: replacing source observations retained stale procedure-entry quality")]
    fn replacement_refreshes_entry_quality_on_shared_and_rebuilt_overlays() {
        let fixture = call_location_fixture(
            "class Holder { static void run(String x) {} static void hidden(String x) {} }",
            &["run", "hidden"],
            &[],
        );
        let root = &fixture.procedures[0];
        let hidden = &fixture.procedures[1];
        let event = |procedure: &ProcedureHandle| {
            let point = procedure
                .point_handle(procedure.semantics().entry_point())
                .unwrap();
            let carrier = ValueFlowCarrier::Port(
                ProcedurePortHandle::parameter(procedure.clone(), 0).unwrap(),
            );
            ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
                point,
                ValueFlowObservationPhase::BeforeEffects,
                carrier,
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
        };
        let entered = event(root);
        let unentered = event(hidden);
        let sink = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(entered.point(), 0, ValueFlowEventKind::Sink).unwrap(),
            entered.point().clone(),
            ValueFlowObservationPhase::BeforeEffects,
            entered.carrier().clone(),
            ProofStatus::Unproven("sink evidence".into()),
            EvidenceCompleteness::Complete,
        );
        let base = ValueFlowPlan::try_new(
            root.clone(),
            fixture.snapshots.clone(),
            Vec::new(),
            vec![entered.clone(), unentered.clone()],
            vec![sink],
        )
        .unwrap();
        // A pruned source retains its original precedence over sink evidence.
        assert!(matches!(base.first_incomplete_cause(), Some(
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
        ) if procedure.durable_key() == hidden.durable_key()));
        assert!(
            base.incomplete_causes()
                .iter()
                .any(|cause| matches!(cause, ValueFlowIncompleteCause::SinkEvidence { .. }))
        );
        let ordered_slice = base.clone().retain_flows_reaching(std::iter::empty());
        assert!(
            ordered_slice
                .sources()
                .all(|(_, source)| source.key() != unentered.key())
        );
        assert_eq!(
            ordered_slice.first_incomplete_cause(),
            base.first_incomplete_cause()
        );
        assert!(
            ordered_slice
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause, ValueFlowIncompleteCause::SinkEvidence { .. }))
        );

        // An execution slice may discard the unentered source's carrier,
        // but must retain the discovery obligation it contributed.
        let clean_sink = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(entered.point(), 0, ValueFlowEventKind::Sink).unwrap(),
            entered.point().clone(),
            ValueFlowObservationPhase::BeforeEffects,
            entered.carrier().clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let slice_base = ValueFlowPlan::try_new(
            root.clone(),
            fixture.snapshots.clone(),
            Vec::new(),
            vec![entered.clone(), unentered.clone()],
            vec![clean_sink.clone()],
        )
        .unwrap();
        // Use a separate fixture with a second, mounted carrier so the shared
        // and rebuilt paths both exercise a source outside the classified roots.
        {
            let fixture = call_location_fixture(
                "class Holder { static void run(String x, String y) { String z = y; } static void hidden(String x) {} }",
                &["run", "hidden"],
                &[],
            );
            let root = &fixture.procedures[0];
            let hidden = &fixture.procedures[1];
            let entered = event(root);
            let unentered = event(hidden);
            let sink = ValueFlowSinkSpec::new(
                ValueFlowEventKey::at_point(entered.point(), 0, ValueFlowEventKind::Sink).unwrap(),
                entered.point().clone(),
                ValueFlowObservationPhase::BeforeEffects,
                entered.carrier().clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let base = ValueFlowPlan::try_new(
                root.clone(),
                fixture.snapshots.clone(),
                Vec::new(),
                vec![entered.clone(), unentered.clone()],
                vec![sink.clone()],
            )
            .unwrap();
            let outside = ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(entered.point(), 2, ValueFlowEventKind::Source)
                    .unwrap(),
                entered.point().clone(),
                ValueFlowObservationPhase::BeforeEffects,
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap()),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            for rebuild in [false, true] {
                let refinement = if rebuild {
                    [(entered.point().clone(), 0)].into_iter().collect()
                } else {
                    HashSet::default()
                };
                let replace = |source: ValueFlowSourceSpec| {
                    base.with_replaced_sources_and_edge_kills(
                        vec![source].into(),
                        Vec::new(),
                        &refinement,
                        &HashSet::default(),
                    )
                    .unwrap()
                };
                let within = replace(entered.clone());
                assert_eq!(within.shares_backbone_for_test(&base), !rebuild);
                assert!(within.discovery_complete());
                let outside_plan = replace(outside.clone());
                let mut repeated = outside_plan.clone();
                for key in 3..12 {
                    let fresh = ValueFlowSourceSpec::new(
                        ValueFlowEventKey::at_point(
                            entered.point(),
                            key,
                            ValueFlowEventKind::Source,
                        )
                        .unwrap(),
                        entered.point().clone(),
                        ValueFlowObservationPhase::BeforeEffects,
                        outside.carrier().clone(),
                        ProofStatus::Proven,
                        EvidenceCompleteness::Complete,
                    );
                    repeated = repeated
                        .with_replaced_sources_and_edge_kills(
                            vec![fresh].into(),
                            vec![],
                            &refinement,
                            &HashSet::default(),
                        )
                        .unwrap();
                    assert_eq!(repeated.retained_obligations_count_for_test(), 2);
                    assert_eq!(
                        repeated.incomplete_causes(),
                        outside_plan.incomplete_causes()
                    );
                    assert_eq!(
                        repeated.discovery_complete(),
                        outside_plan.discovery_complete()
                    );
                }
                assert_eq!(outside_plan.shares_backbone_for_test(&base), !rebuild);
                assert!(!outside_plan.discovery_complete());
                assert!(!outside_plan.endpoint_discovery_complete_for_test());
                assert!(
                    outside_plan
                        .incomplete_causes()
                        .iter()
                        .any(|cause| matches!(cause,
                    ValueFlowIncompleteCause::UnenteredProcedure { procedure }
                        if procedure.durable_key() == hidden.durable_key()))
                );
            }
        }
        // Slice records retain key identity even when their endpoint facts match.
        {
            let hidden_other = ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(unentered.point(), 1, ValueFlowEventKind::Source)
                    .unwrap(),
                unentered.point().clone(),
                ValueFlowObservationPhase::BeforeEffects,
                unentered.carrier().clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let dual = ValueFlowPlan::try_new(
                root.clone(),
                fixture.snapshots.clone(),
                Vec::new(),
                vec![entered.clone(), unentered.clone(), hidden_other],
                vec![clean_sink.clone()],
            )
            .unwrap();
            let sliced = dual.retain_flows_reaching(std::iter::empty());
            assert!(
                sliced
                    .sources()
                    .all(|(_, source)| source.key() != unentered.key())
            );
            let moved = ValueFlowSourceSpec::new(
                unentered.key().clone(),
                entered.point().clone(),
                ValueFlowObservationPhase::BeforeEffects,
                entered.carrier().clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let replaced = sliced
                .with_replaced_sources_and_edge_kills(
                    vec![moved].into(),
                    vec![],
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .unwrap();
            assert!(
                !replaced.discovery_complete(),
                "the other hidden key remains an obligation"
            );
            assert!(replaced.incomplete_causes().iter().any(|cause| matches!(cause,
                ValueFlowIncompleteCause::UnenteredProcedure { procedure } if procedure.durable_key() == hidden.durable_key())));
        }
        // A later local-rule cause must not displace an existing endpoint cause.
        let late_rule = slice_base
            .clone()
            .with_local_rules(vec![ValueFlowLocalRuleSpec::new(
                entered.point().clone(),
                entered.carrier().clone(),
                entered.carrier().clone(),
                ProofStatus::Unproven("late rule evidence".into()),
                EvidenceCompleteness::Complete,
            )])
            .unwrap();
        assert!(matches!(late_rule.first_incomplete_cause(), Some(
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
        ) if procedure.durable_key() == hidden.durable_key()));
        assert!(
            late_rule
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause, ValueFlowIncompleteCause::LocalRuleEvidence { .. }))
        );
        let late_slice = late_rule.retain_flows_reaching(std::iter::empty());
        assert!(matches!(late_slice.first_incomplete_cause(), Some(
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
        ) if procedure.durable_key() == hidden.durable_key()));
        assert!(
            late_slice
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause, ValueFlowIncompleteCause::LocalRuleEvidence { .. }))
        );

        let sliced = slice_base.clone().retain_flows_reaching(std::iter::empty());
        assert_eq!(sliced.sources().count(), 1);
        assert!(
            sliced
                .sources()
                .all(|(_, source)| source.key() != unentered.key())
        );
        assert!(!sliced.discovery_complete());
        assert!(!sliced.endpoint_discovery_complete_for_test());
        let cancellation = CancellationToken::default();
        let result = solve_value_flow_with_summaries(
            root,
            &fixture.workspace.icfg_provider(),
            &sliced,
            &mut SemanticBudget::default(),
            &mut DataflowRequest::new(&mut SolverBudget::default(), &cancellation),
        )
        .expect("sliced plan executes");
        assert!(!result.is_complete());
        assert!(!result.is_proven_by_authored_summaries());
        assert!(
            sliced
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause,
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
                if procedure.durable_key() == hidden.durable_key()))
        );
        assert_eq!(sliced.incomplete_causes(), slice_base.incomplete_causes());

        // Replacing a sliced source by key must supersede its old evidence,
        // while a replacement that omits the key retains the old obligation.
        let incomplete = ValueFlowSourceSpec::new(
            unentered.key().clone(),
            unentered.point().clone(),
            ValueFlowObservationPhase::BeforeEffects,
            unentered.carrier().clone(),
            ProofStatus::Unproven("old source evidence".into()),
            EvidenceCompleteness::Complete,
        );
        let complete_replacement = ValueFlowSourceSpec::new(
            unentered.key().clone(),
            entered.point().clone(),
            ValueFlowObservationPhase::BeforeEffects,
            entered.carrier().clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        // A sliced plan has private pruned obligations and cannot be batched
        // with another plan, even when propagation inputs are compatible.
        let union_pruned = base.clone().retain_flows_reaching(std::iter::empty());
        assert!(
            union_pruned
                .sources()
                .all(|(_, source)| source.key() != unentered.key())
        );
        let union_live = union_pruned
            .with_replaced_sources_and_edge_kills(
                vec![entered.clone(), complete_replacement.clone()].into(),
                Vec::new(),
                &HashSet::default(),
                &HashSet::default(),
            )
            .unwrap();
        assert!(union_pruned.has_same_propagation_semantics(&union_live));
        assert!(union_pruned.has_same_executable_owners(&union_live));
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility(&[
                &union_pruned,
                &union_live,
                &union_pruned,
            ]),
            vec![vec![0], vec![1], vec![2]]
        );
        assert!(matches!(
            ValueFlowPlan::union_observations(&[&union_pruned, &union_live]),
            Err(ValueFlowPlanError::IncompatibleObservationUnion)
        ));
        let single = ValueFlowPlan::union_observations(&[&union_pruned]).unwrap();
        assert!(!single.discovery_complete());
        assert!(
            single
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause,
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
                if procedure.durable_key() == hidden.durable_key()))
        );

        let evidence_base = ValueFlowPlan::try_new(
            root.clone(),
            fixture.snapshots.clone(),
            Vec::new(),
            vec![entered.clone(), incomplete],
            vec![clean_sink],
        )
        .unwrap();
        let evidence_slice = evidence_base.retain_flows_reaching(std::iter::empty());
        assert!(
            evidence_slice
                .sources()
                .all(|(_, source)| source.key() != unentered.key())
        );
        assert!(
            evidence_slice
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause, ValueFlowIncompleteCause::SourceEvidence { .. }))
        );
        for rebuild in [false, true] {
            let refinement = if rebuild {
                [(entered.point().clone(), 0)].into_iter().collect()
            } else {
                HashSet::default()
            };
            let replace = |source: ValueFlowSourceSpec| {
                evidence_slice
                    .with_replaced_sources_and_edge_kills(
                        vec![source].into(),
                        Vec::new(),
                        &refinement,
                        &HashSet::default(),
                    )
                    .unwrap()
            };
            let replaced = replace(complete_replacement.clone());
            assert_eq!(replaced.shares_backbone_for_test(&evidence_slice), !rebuild);
            assert!(
                replaced.discovery_complete(),
                "matching replacement must supersede old evidence"
            );
            assert!(replaced.incomplete_causes().is_empty());
            let omitted = replace(entered.clone());
            assert!(!omitted.discovery_complete());
            assert!(
                omitted
                    .incomplete_causes()
                    .iter()
                    .any(|cause| matches!(cause, ValueFlowIncompleteCause::SourceEvidence { .. }))
            );
        }

        let base = base
            .with_local_rules(vec![ValueFlowLocalRuleSpec::new(
                entered.point().clone(),
                entered.carrier().clone(),
                entered.carrier().clone(),
                ProofStatus::Unproven("local rule evidence".into()),
                EvidenceCompleteness::Complete,
            )])
            .unwrap();
        for rebuild in [false, true] {
            let refinement = if rebuild {
                [(entered.point().clone(), 0)].into_iter().collect()
            } else {
                HashSet::default()
            };
            let replace = |plan: &ValueFlowPlan, source: ValueFlowSourceSpec| {
                plan.with_replaced_sources_and_edge_kills(
                    vec![source].into(),
                    Vec::new(),
                    &refinement,
                    &HashSet::default(),
                )
                .unwrap()
            };
            let closed_source = replace(&base, entered.clone());
            assert!(!closed_source.incomplete_causes().iter().any(|cause| matches!(cause, ValueFlowIncompleteCause::UnenteredProcedure { procedure } if procedure.durable_key() == hidden.durable_key())));
            assert!(
                closed_source
                    .incomplete_causes()
                    .iter()
                    .any(|cause| matches!(cause, ValueFlowIncompleteCause::SinkEvidence { .. }))
            );
            let open_source = replace(&closed_source, unentered.clone());
            assert!(open_source.incomplete_causes().iter().any(|cause| matches!(cause, ValueFlowIncompleteCause::UnenteredProcedure { procedure } if procedure.durable_key() == hidden.durable_key())));
            assert!(
                open_source.incomplete_causes().iter().any(|cause| matches!(
                    cause,
                    ValueFlowIncompleteCause::LocalRuleEvidence { .. }
                ))
            );
            assert!(!open_source.endpoint_discovery_complete_for_test());
            assert!(!open_source.discovery_complete());
        }
    }
    #[test]
    #[hardwon("#17325: a replaced call counted an unentered callee as entered")]
    fn curated_replacement_entry_respects_callbacks_and_overlay_order() {
        let fixture = call_location_fixture(
            "class Holder { static void run(String x, String y) { wrapped(x); String z = y; } static void wrapped(String x) {} }",
            &["run", "wrapped"],
            &[(0, 0, 1)],
        );
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let call = root
            .call_site_handle(root.semantics().call_sites()[0].id)
            .unwrap();
        let event = |procedure: &ProcedureHandle| {
            let point = procedure
                .point_handle(procedure.semantics().entry_point())
                .unwrap();
            ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
                point,
                ValueFlowObservationPhase::BeforeEffects,
                ValueFlowCarrier::Port(
                    ProcedurePortHandle::parameter(procedure.clone(), 0).unwrap(),
                ),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
        };
        let root_source = event(root);
        let callee_source = event(callee);
        let model = ValueFlowCuratedCallModel::new(
            call.clone(),
            CuratedCallModel::try_new(
                ExternalSummaryModelId::new("test.entry-replacement").unwrap(),
                ExternalSummaryContentHash::hash_bytes(b"entry-replacement"),
                vec![],
            )
            .unwrap(),
        );
        let build = |behavior, callbacks| {
            ValueFlowPlan::with_external_summary_inputs(
                root.clone(),
                fixture.snapshots.clone(),
                vec![ValueFlowInput::new(
                    fixture.bindings[0].clone(),
                    SemanticInputStatus::Complete,
                )],
                vec![root_source.clone(), callee_source.clone()],
                vec![],
                vec![],
                behavior,
                vec![],
                ExternalSemanticSummarySet::default(),
                &[],
                callbacks,
            )
            .unwrap()
        };
        let replace = |plan: &ValueFlowPlan| {
            plan.with_replaced_sources_and_edge_kills(
                vec![callee_source.clone()].into(),
                vec![],
                &HashSet::default(),
                &HashSet::default(),
            )
            .unwrap()
        };
        let base = build(UnmodeledCallBehavior::Optimistic, vec![]);
        // Later model installation must reclassify the original callee source.
        let outside = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(root_source.point(), 2, ValueFlowEventKind::Source)
                .unwrap(),
            root_source.point().clone(),
            ValueFlowObservationPhase::BeforeEffects,
            ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap()),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let replace_outside = |plan: &ValueFlowPlan| {
            plan.with_replaced_sources_and_edge_kills(
                vec![outside.clone()].into(),
                vec![],
                &HashSet::default(),
                &HashSet::default(),
            )
            .unwrap()
        };
        let model_then_outside = replace_outside(
            &base
                .clone()
                .with_curated_call_models(vec![model.clone()])
                .unwrap(),
        );
        let outside_then_model = replace_outside(&base)
            .with_curated_call_models(vec![model.clone()])
            .unwrap();
        assert_eq!(
            model_then_outside.incomplete_causes(),
            outside_then_model.incomplete_causes()
        );
        assert_eq!(
            model_then_outside.first_incomplete_cause(),
            outside_then_model.first_incomplete_cause()
        );
        assert!(!model_then_outside.endpoint_discovery_complete_for_test());
        assert!(!outside_then_model.endpoint_discovery_complete_for_test());
        assert!(
            model_then_outside
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause,
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
                if procedure.durable_key() == callee.durable_key()))
        );
        let slice_sink = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(root_source.point(), 0, ValueFlowEventKind::Sink).unwrap(),
            root_source.point().clone(),
            ValueFlowObservationPhase::BeforeEffects,
            root_source.carrier().clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let slice_base = ValueFlowPlan::with_external_summary_inputs(
            root.clone(),
            fixture.snapshots.clone(),
            vec![ValueFlowInput::new(
                fixture.bindings[0].clone(),
                SemanticInputStatus::Complete,
            )],
            vec![root_source.clone(), callee_source.clone()],
            vec![slice_sink],
            vec![],
            UnmodeledCallBehavior::Optimistic,
            vec![],
            ExternalSemanticSummarySet::default(),
            &[],
            vec![],
        )
        .unwrap();
        let slice_then_model = slice_base
            .clone()
            .retain_flows_reaching(std::iter::empty())
            .with_curated_call_models(vec![model.clone()])
            .unwrap();
        let model_then_slice = slice_base
            .with_curated_call_models(vec![model.clone()])
            .unwrap()
            .retain_flows_reaching(std::iter::empty());
        assert!(
            slice_then_model
                .sources()
                .all(|(_, source)| source.key() != callee_source.key())
        );
        assert_eq!(
            slice_then_model.incomplete_causes(),
            model_then_slice.incomplete_causes()
        );
        assert_eq!(
            slice_then_model.discovery_complete(),
            model_then_slice.discovery_complete()
        );
        assert!(!slice_then_model.endpoint_discovery_complete_for_test());
        assert!(
            slice_then_model
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause,
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
                if procedure.durable_key() == callee.durable_key()))
        );
        let model_first = replace(
            &base
                .clone()
                .with_curated_call_models(vec![model.clone()])
                .unwrap(),
        );
        let source_first = replace(&base)
            .with_curated_call_models(vec![model.clone()])
            .unwrap();
        assert_eq!(
            model_first.incomplete_causes(),
            source_first.incomplete_causes()
        );
        assert_eq!(
            model_first.discovery_complete(),
            source_first.discovery_complete()
        );
        assert!(model_first.incomplete_causes().iter().any(|cause| matches!(cause, ValueFlowIncompleteCause::UnenteredProcedure { procedure } if procedure.durable_key() == callee.durable_key())));
        for (behavior, entered) in [
            (UnmodeledCallBehavior::Optimistic, true),
            (UnmodeledCallBehavior::RequireModel, false),
        ] {
            let plan = build(behavior, vec![(call.clone(), callee.clone())])
                .with_curated_call_models(vec![model.clone()])
                .unwrap();
            assert!(plan.is_callback_entry(&call, callee));
            assert_eq!(plan.incomplete_causes().iter().any(|cause| matches!(cause, ValueFlowIncompleteCause::UnenteredProcedure { procedure } if procedure.durable_key() == callee.durable_key())), !entered);
        }
    }
    #[test]
    #[hardwon("#12430: fixed-point semantic coverage was mislabeled as a provider failure")]
    fn summary_result_retains_content_gaps_and_real_execution_stops() {
        use crate::dataflow::{
            SolverTermination, SolverWork, SummaryCoverage, SummaryMetrics, WitnessArena,
            WitnessRetentionLimits,
        };
        use crate::value_flow::{ValueFlowDiscoveryStatus, ValueFlowSummaryResult};
        use brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause;
        use brokk_bifrost_analysis::analyzer::semantic::{
            IcfgLimitKind, SemanticBudgetDimension, SemanticBudgetExceeded, SemanticWork,
        };

        let mut plan = value_flow_plan_from_source(
            "package fixture\nfunc run(input string) string { return input }\n",
        );
        let point = plan
            .root()
            .point_handle(plan.root().semantics().entry_point())
            .unwrap();
        let semantic_gap = || {
            SummaryBoundary::new(
                point.clone(),
                None,
                SummaryBoundaryKind::Semantic(SemanticInputStatus::Unsupported {
                    capability: SemanticCapability::NormalControlFlow,
                }),
                &OracleCallContext::empty(),
            )
        };
        let solve_result = |plan: &ValueFlowPlan, termination, boundaries| {
            ValueFlowSummaryResult::from_result(
                plan,
                SummaryDataflowResult::from_parts(
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    SummaryCoverage::from_parts(Vec::new(), Vec::new(), boundaries),
                    termination,
                    SolverWork::default(),
                    SemanticWork::default(),
                    SummaryMetrics::default(),
                    WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
                    false,
                    brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
                ),
            )
            .unwrap()
        };
        let content = solve_result(&plan, SolverTermination::FixedPoint, vec![semantic_gap()]);
        assert!(!content.is_complete());
        assert_eq!(
            content.discovery_status(),
            ValueFlowDiscoveryStatus::Content
        );
        assert_eq!(content.discovery_status().execution_cause(), None);

        let cancelled = solve_result(&plan, SolverTermination::Cancelled, vec![semantic_gap()]);
        assert_eq!(
            cancelled.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Cancelled)
        );
        let limit = SummaryBoundary::new(
            point.clone(),
            None,
            SummaryBoundaryKind::Limit(IcfgLimitKind::CallDepth),
            &OracleCallContext::empty(),
        );
        let budget = solve_result(
            &plan,
            SolverTermination::FixedPoint,
            vec![semantic_gap(), limit],
        );
        assert_eq!(
            budget.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Budget)
        );

        let solver_budget = solve_result(
            &plan,
            SolverTermination::ExceededBudget(crate::dataflow::SolverBudgetExceeded::new(
                crate::dataflow::SolverBudgetDimension::ReachedStates,
                1,
                2,
                brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict::Content,
            )),
            vec![semantic_gap()],
        );
        assert_eq!(
            solver_budget.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Budget)
        );
        assert!(!solver_budget.is_proven_by_authored_summaries());
        let cancellation_boundary = SummaryBoundary::new(
            point.clone(),
            None,
            SummaryBoundaryKind::Semantic(SemanticInputStatus::Cancelled),
            &OracleCallContext::empty(),
        );
        let mixed_coverage = solve_result(
            &plan,
            SolverTermination::FixedPoint,
            vec![semantic_gap(), cancellation_boundary],
        );
        assert_eq!(
            mixed_coverage.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Cancelled)
        );

        // Discovery input stops remain operational even when the retained
        // coverage's dominant semantic status is an unsupported capability.
        for (status, expected) in [
            (
                SemanticInputStatus::Cancelled,
                DerivationExecutionCause::Cancelled,
            ),
            (
                SemanticInputStatus::ExceededBudget {
                    exceeded: SemanticBudgetExceeded::new(
                        SemanticBudgetDimension::SourceBytes,
                        1,
                        2,
                    ),
                },
                DerivationExecutionCause::Budget,
            ),
        ] {
            plan.set_discovery_status_for_test(status);
            let stopped = solve_result(&plan, SolverTermination::FixedPoint, vec![semantic_gap()]);
            assert!(!stopped.is_complete());
            assert_eq!(stopped.discovery_status().execution_cause(), Some(expected));
        }
    }

    #[test]
    #[hardwon("#11031: incomplete call binding or callee snapshot suppressed a global passthrough")]
    fn incomplete_call_binding_input_preserves_global_passthrough() {
        use crate::dataflow::SemanticInputStatus::{Complete, Unknown};
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        let fixture = call_location_fixture(
            r#"class Holder {
    static String q;
    static void first() { q = "first"; }
    static void second() { q = "second"; }
    static void driver() { first(); }
}
"#,
            &["driver", "first", "second"],
            &[(0, 0, 1), (0, 0, 2)],
        );
        let root = &fixture.procedures[0];
        let snapshots = &fixture.snapshots;
        let bindings = &fixture.bindings;
        let call = bindings[0].call().clone();
        let global = snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location)
                    if is_global_root_for_test(location.path().root()) =>
                {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee touches global");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let call_point = root
            .point_handle(
                root.semantics()
                    .call_site(call.id())
                    .expect("call row")
                    .point,
            )
            .expect("call point");
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source).expect("source key"),
            entry.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        for (statuses, callee_statuses, extra_snapshot_statuses) in [
            (vec![Complete], vec![Complete], vec![]),
            (vec![Unknown], vec![Complete], vec![]),
            (vec![Complete, Complete], vec![Complete, Complete], vec![]),
            (vec![Complete, Unknown], vec![Complete, Complete], vec![]),
            (vec![Unknown, Complete], vec![Complete, Complete], vec![]),
            (vec![Complete], vec![Unknown], vec![]),
            (vec![Complete, Complete], vec![Complete, Unknown], vec![]),
            (vec![Complete, Complete], vec![Unknown, Complete], vec![]),
            (vec![Complete], vec![Complete], vec![(1, Complete)]),
            (vec![Complete], vec![Complete], vec![(1, Unknown)]),
            (vec![Complete], vec![Unknown], vec![(1, Complete)]),
        ] {
            for reverse in [false, true] {
                let complete = statuses
                    .iter()
                    .chain(&callee_statuses)
                    .all(|status| status.is_complete())
                    && extra_snapshot_statuses
                        .iter()
                        .all(|(_, status)| status.is_complete());
                let mut inputs = bindings
                    .iter()
                    .zip(&statuses)
                    .map(|(binding, status)| ValueFlowInput::new(binding.clone(), *status))
                    .collect::<Vec<_>>();
                let mut mounted_snapshots = vec![snapshots[0].clone()];
                for (input, status) in snapshots[1..=statuses.len()].iter().zip(&callee_statuses) {
                    assert!(
                        input.status().is_complete(),
                        "fixture callee input starts complete"
                    );
                    assert_eq!(input.value().coverage(), CandidateCoverage::Exhaustive);
                    // Unknown with exhaustive retained payload must remain
                    // Incomplete, rather than Open/no-gap becoming refined Complete.
                    mounted_snapshots.push(ValueFlowInput::new(input.value().clone(), *status));
                }
                for (index, status) in &extra_snapshot_statuses {
                    mounted_snapshots.push(ValueFlowInput::new(
                        snapshots[*index].value().clone(),
                        *status,
                    ));
                }
                if reverse {
                    inputs.reverse();
                    mounted_snapshots.reverse();
                }
                let plan = ValueFlowPlan::try_new(
                    root.clone(),
                    mounted_snapshots,
                    inputs,
                    vec![source.clone()],
                    Vec::new(),
                )
                .expect("global call plan");
                if !complete {
                    assert!(!plan.discovery_complete());
                    assert_eq!(plan.discovery_status(), SemanticInputStatus::Unknown);
                }
                let carrier = plan.carrier_id(&global).expect("global carrier");
                for binding in bindings.iter().take(statuses.len()) {
                    for kind in [
                        CallFlowRuleKind::Call,
                        CallFlowRuleKind::NormalReturn,
                        CallFlowRuleKind::ExceptionalReturn,
                    ] {
                        assert!(
                            plan.call_rules_in_context(&call, binding.callee(), kind, None)
                                .any(|rule| rule.source == carrier
                                    && rule.target == carrier
                                    && rule.proof == ProofStatus::Proven
                                    && rule.completeness == EvidenceCompleteness::Complete)
                        );
                    }
                }
                let fact = ValueFlowFact::carrier_fact(
                    plan.sources().next().expect("seed source").0,
                    carrier,
                    ValueFlowUncertainty::empty(),
                );
                for kind in [
                    IcfgEdgeKind::CallToNormalContinuation,
                    IcfgEdgeKind::CallToExceptionalContinuation,
                ] {
                    let continuation = root
                        .point_handle(match kind {
                            IcfgEdgeKind::CallToNormalContinuation => {
                                root.semantics().normal_exit_point()
                            }
                            IcfgEdgeKind::CallToExceptionalContinuation => {
                                root.semantics().exceptional_exit_point()
                            }
                            _ => unreachable!("only call continuations are tested"),
                        })
                        .expect("continuation");
                    let edge = DataflowEdge::new(
                        kind,
                        Some(&call),
                        &call_point,
                        &continuation,
                        &ProofStatus::Proven,
                        &EvidenceCompleteness::Complete,
                    );
                    let mut output = Facts(Vec::new());
                    ValueFlowProblem::new(&plan).call_to_return_flow(edge, fact, &mut output);
                    assert_eq!(
                        output.0.iter().any(|emitted| {
                            emitted.source() == fact.source() && emitted.carrier() == Some(carrier)
                        }),
                        !complete,
                        "bindings={statuses:?}, callees={callee_statuses:?}, extra_snapshots={extra_snapshot_statuses:?}, reverse={reverse}, kind={kind:?}, facts={:?}",
                        output.0
                    );
                    if complete {
                        assert!(output.0.is_empty(), "complete call replaces passthrough");
                    }
                }
            }
        }
    }
    #[test]
    #[hardwon(
        "#11031: curated replacement lost globals by trusting unexecuted native return rules"
    )]
    fn curated_replacement_preserves_globals_in_summary_execution() {
        use crate::dataflow::{
            DataflowRequest, ExternalSummaryContentHash, ExternalSummaryModelId, SolverBudget,
            SummaryExit,
        };
        use crate::value_flow::solve_value_flow_with_summaries;

        let fixture = call_location_fixture(
            "class Holder { static int q;\n\
             static int first(int x) { int read = q; return 0; }\n\
             static void driver(int x) { int result = first(x); } }\n",
            &["driver", "first"],
            &[(0, 0, 1)],
        );
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let call = fixture.bindings[0].call();
        let row = root.semantics().call_site(call.id()).expect("call row");
        let point = root.point_handle(row.point).expect("call point");
        let continuations = [
            root.point_handle(
                row.normal_continuation
                    .target()
                    .expect("normal continuation"),
            )
            .expect("normal point"),
            root.point_handle(
                row.exceptional_continuation
                    .target()
                    .expect("exceptional continuation"),
            )
            .expect("exceptional point"),
        ];
        assert!(continuations.iter().all(|next| next != &point));
        let global = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location)
                    if is_global_root_for_test(location.path().root()) =>
                {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("native callee reads the global");
        let argument = ValueFlowCarrier::for_value(
            root.value_handle(row.arguments[0].value)
                .expect("argument value"),
        );
        let returned = ValueFlowCarrier::for_value(
            root.value_handle(row.result.expect("call result"))
                .expect("result value"),
        );
        let sources: Vec<_> = [global.clone(), argument.clone()]
            .into_iter()
            .enumerate()
            .map(|(ordinal, carrier)| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(
                        &point,
                        u32::try_from(ordinal).unwrap(),
                        ValueFlowEventKind::Source,
                    )
                    .expect("source key"),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect();
        let mut sinks = continuations
            .iter()
            .map(|next| {
                ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(next, 0, ValueFlowEventKind::Sink)
                        .expect("global sink key"),
                    next.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    global.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect::<Vec<_>>();
        sinks.push(ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(&continuations[0], 1, ValueFlowEventKind::Sink)
                .expect("scalar sink key"),
            continuations[0].clone(),
            ValueFlowObservationPhase::BeforeEffects,
            returned.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        ));
        let base = ValueFlowPlan::try_new(
            root.clone(),
            fixture.snapshots.clone(),
            vec![ValueFlowInput::new(
                fixture.bindings[0].clone(),
                SemanticInputStatus::Complete,
            )],
            sources,
            sinks,
        )
        .expect("native complete plan");
        assert!(
            base.discovery_complete(),
            "retain real complete caller/callee inputs"
        );
        let model = CuratedCallModel::try_new(
            ExternalSummaryModelId::new("test.scalar-replacement").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"scalar-replacement"),
            vec![
                SummaryTransfer::try_new(
                    SummaryPort::Parameter(0),
                    SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::NormalReturn)
                        .unwrap(),
                    SummaryEvidence::proven_complete(),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        for curated in [false, true] {
            let plan = if curated {
                base.clone()
                    .with_curated_call_models(vec![ValueFlowCuratedCallModel::new(
                        call.clone(),
                        model.clone(),
                    )])
                    .expect("test-only scalar replacement")
            } else {
                base.clone()
            };
            assert_eq!(plan.has_curated_call_model(call), curated);
            let global_id = plan.carrier_id(&global).expect("global carrier");
            // These native positives remain independently valid plan rows even
            // when the model prevents the engine from executing them.
            for kind in [
                CallFlowRuleKind::Call,
                CallFlowRuleKind::NormalReturn,
                CallFlowRuleKind::ExceptionalReturn,
            ] {
                assert!(
                    plan.call_rules_in_context(call, callee, kind, None)
                        .any(|rule| {
                            rule.source == global_id
                                && rule.target == global_id
                                && rule.proof == ProofStatus::Proven
                                && rule.completeness == EvidenceCompleteness::Complete
                        }),
                    "retained native positive {kind:?}, curated={curated}"
                );
            }
            let cancellation = CancellationToken::default();
            let result = solve_value_flow_with_summaries(
                root,
                &fixture.workspace.icfg_provider(),
                &plan,
                &mut SemanticBudget::default(),
                &mut DataflowRequest::new(&mut SolverBudget::default(), &cancellation),
            )
            .expect("actual summary execution");
            let meets = |source_carrier: &ValueFlowCarrier,
                         sink_carrier: &ValueFlowCarrier,
                         sink_point: &ProgramPointHandle| {
                result.meetings().iter().any(|meeting| {
                    plan.source(meeting.source()).expect("source").carrier() == source_carrier
                        && plan.sink(meeting.sink()).expect("sink").carrier() == sink_carrier
                        && plan.sink(meeting.sink()).expect("sink").point() == sink_point
                })
            };
            // The native body returns a constant. Only the curated scalar row
            // can make the argument reach its result, proving replacement ran.
            assert_eq!(
                meets(&argument, &returned, &continuations[0]),
                curated,
                "scalar model positive, curated={curated}, result={result:?}"
            );
            assert!(
                meets(&global, &global, &continuations[0]),
                "unchanged global across actual normal continuation, curated={curated}, result={result:?}"
            );
            if curated {
                assert!(
                    meets(&global, &global, &continuations[1]),
                    "replacement scaffolding preserves global at exceptional continuation, result={result:?}"
                );
            }
        }
    }
    #[test]
    #[hardwon("#11031: backward global bypass preserved identity suppressed by forward transport")]
    fn global_call_identity_agrees_in_forward_and_inverse_callbacks() {
        use crate::dataflow::{
            BackwardDistributiveDataflowProblem, DataflowEdge, DataflowOutput,
            DistributiveDataflowProblem, SemanticInputStatus,
        };
        use crate::value_flow::{
            BackwardValueFlowFact, BackwardValueFlowPhase, ValueFlowFact, ValueFlowProblem,
            ValueFlowUncertainty,
        };

        let fixture = call_location_fixture(
            "class Holder { static int q; static int untouched;\n\
             static void first() { q = 1; }\n\
             static void driver(int ordinary) { untouched = 0; first(); } }\n",
            &["driver", "first"],
            &[(0, 0, 1)],
        );
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let call = fixture.bindings[0].call();
        let call_row = root.semantics().call_site(call.id()).expect("call row");
        let call_point = root.point_handle(call_row.point).expect("call point");
        let normal = root
            .point_handle(
                call_row
                    .normal_continuation
                    .target()
                    .expect("normal continuation"),
            )
            .expect("normal point");
        let exceptional = root
            .point_handle(
                call_row
                    .exceptional_continuation
                    .target()
                    .expect("exceptional continuation"),
            )
            .expect("exceptional point");
        assert_ne!(
            normal, call_point,
            "sink and source must be distinct points"
        );
        assert_ne!(
            exceptional, call_point,
            "sink and source must be distinct points"
        );
        let touched = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location)
                    if is_global_root_for_test(location.path().root()) =>
                {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee global");
        let untouched = fixture.snapshots[0]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location)
                    if is_global_root_for_test(location.path().root()) =>
                {
                    let carrier = ValueFlowCarrier::Location(location.clone());
                    (carrier != touched).then_some(carrier)
                }
                _ => None,
            })
            .expect("caller global untouched by the callee");
        let ordinary = ValueFlowCarrier::Port(
            ProcedurePortHandle::parameter(root.clone(), 0).expect("ordinary parameter"),
        );
        let carriers = [touched.clone(), untouched, ordinary];
        let sources = carriers
            .iter()
            .enumerate()
            .map(|(ordinal, carrier)| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(
                        &call_point,
                        u32::try_from(ordinal).unwrap(),
                        ValueFlowEventKind::Source,
                    )
                    .expect("source key"),
                    call_point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect::<Vec<_>>();
        let mut sinks = Vec::new();
        for point in [&normal, &exceptional] {
            for (ordinal, carrier) in carriers.iter().enumerate() {
                sinks.push(ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(
                        point,
                        u32::try_from(ordinal).unwrap(),
                        ValueFlowEventKind::Sink,
                    )
                    .expect("sink key"),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
            }
        }
        struct Facts<T>(Vec<T>);
        impl<T> DataflowOutput<T> for Facts<T> {
            fn emit(&mut self, fact: T) -> bool {
                self.0.push(fact);
                true
            }
        }
        let explicit_boundary = DispatchBoundaryKind::Unresolved;
        for (binding_status, callee_status, curated) in [
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Complete,
                false,
            ),
            (
                SemanticInputStatus::Unknown,
                SemanticInputStatus::Complete,
                false,
            ),
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Unknown,
                false,
            ),
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Complete,
                true,
            ),
            (
                SemanticInputStatus::Unknown,
                SemanticInputStatus::Complete,
                true,
            ),
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Unknown,
                true,
            ),
        ] {
            assert!(fixture.snapshots[1].status().is_complete());
            assert_eq!(
                fixture.snapshots[1].value().coverage(),
                CandidateCoverage::Exhaustive
            );
            let plan = ValueFlowPlan::try_new(
                root.clone(),
                vec![
                    fixture.snapshots[0].clone(),
                    ValueFlowInput::new(fixture.snapshots[1].value().clone(), callee_status),
                ],
                vec![ValueFlowInput::new(
                    fixture.bindings[0].clone(),
                    binding_status,
                )],
                sources.clone(),
                sinks.clone(),
            )
            .expect("structured forward/backward plan");
            let plan = if curated {
                // This void, no-argument replacement states no transfers. Its
                // unrelated globals still use the implicit caller identity.
                plan.with_curated_call_models(vec![ValueFlowCuratedCallModel::new(
                    call.clone(),
                    CuratedCallModel::try_new(
                        crate::dataflow::ExternalSummaryModelId::new("test.void-replacement")
                            .unwrap(),
                        crate::dataflow::ExternalSummaryContentHash::hash_bytes(
                            b"void-replacement",
                        ),
                        Vec::new(),
                    )
                    .unwrap(),
                )])
                .expect("test-only replacement model")
            } else {
                plan
            };
            let complete = binding_status.is_complete() && callee_status.is_complete();
            assert_eq!(
                plan.discovery_complete(),
                complete,
                "complete twin must actually qualify for complete reverse semantics"
            );
            assert!(!plan.has_contextual_bindings());
            assert!(!plan.has_edge_kills());
            // This invokes the real reverse validator. Incomplete discovery
            // remains a result/planner constraint, not a fabricated rejection.
            let inverse =
                crate::value_flow::backward_client::backward_problem_without_captures_for_test(
                    &plan,
                )
                .expect("actual reverse-plan admission");
            let forward = ValueFlowProblem::new(&plan);
            for (kind, continuation) in [
                (IcfgEdgeKind::CallToNormalContinuation, &normal),
                (IcfgEdgeKind::CallToExceptionalContinuation, &exceptional),
            ] {
                for carrier_model in &carriers {
                    let carrier = plan.carrier_id(carrier_model).expect("carrier id");
                    let source = plan
                        .sources()
                        .find(|(_, source)| source.carrier() == carrier_model)
                        .expect("bound source")
                        .0;
                    let sink = plan
                        .sinks()
                        .find(|(_, sink)| {
                            sink.point() == continuation && sink.carrier() == carrier_model
                        })
                        .expect("bound sink")
                        .0;
                    for boundary in [None, Some(&explicit_boundary)] {
                        let mut forward_edge = DataflowEdge::new(
                            kind,
                            Some(call),
                            &call_point,
                            continuation,
                            &ProofStatus::Proven,
                            &EvidenceCompleteness::Complete,
                        );
                        let mut inverse_edge = DataflowEdge::new(
                            kind,
                            Some(call),
                            &call_point,
                            continuation,
                            &ProofStatus::Proven,
                            &EvidenceCompleteness::Complete,
                        );
                        if let Some(boundary) = boundary {
                            forward_edge = forward_edge.with_boundary(boundary);
                            inverse_edge = inverse_edge.with_boundary(boundary);
                        }
                        let mut forward_out = Facts(Vec::new());
                        forward.call_to_return_flow(
                            forward_edge,
                            ValueFlowFact::carrier_fact(
                                source,
                                carrier,
                                ValueFlowUncertainty::empty(),
                            ),
                            &mut forward_out,
                        );
                        let mut inverse_out = Facts(Vec::new());
                        inverse.call_to_return_predecessor_flow(
                            inverse_edge,
                            BackwardValueFlowFact::Demand {
                                sink,
                                carrier,
                                phase: BackwardValueFlowPhase::BeforeEffects,
                                uncertainty: ValueFlowUncertainty::empty(),
                            },
                            &mut inverse_out,
                        );
                        let preserved =
                            curated || !complete || carrier_model != &touched || boundary.is_some();
                        let forward_identity = forward_out.0.iter().find(|row| {
                            row.source() == Some(source) && row.carrier() == Some(carrier)
                        });
                        let inverse_identity = inverse_out.0.iter().find(|row| matches!(row,
                            BackwardValueFlowFact::Demand { carrier: candidate, .. } if *candidate == carrier));
                        assert_eq!(
                            forward_identity.is_some(),
                            preserved,
                            "forward curated={curated},binding={binding_status:?},callee={callee_status:?},kind={kind:?},boundary={boundary:?},carrier={carrier_model:?}"
                        );
                        assert_eq!(
                            inverse_identity.is_some(),
                            preserved,
                            "inverse curated={curated},binding={binding_status:?},callee={callee_status:?},kind={kind:?},boundary={boundary:?},carrier={carrier_model:?}"
                        );
                        assert_eq!(inverse_out.0.iter().any(|row| row.source() == Some(source)
                            && row.sink() == Some(sink)), preserved,
                            "a removed bypass must not meet its caller source");
                        if let (Some(forward), Some(inverse)) = (forward_identity, inverse_identity)
                        {
                            assert_eq!(forward.uncertainty(), inverse.uncertainty());
                        }
                    }
                }
            }
            // Implicit caller identity is distinct from independently proven
            // global Call/Return transport, which must stay usable both ways.
            let global = plan.carrier_id(&touched).expect("global id");
            let source = plan
                .sources()
                .find(|(_, source)| source.carrier() == &touched)
                .expect("global source")
                .0;
            let entry = callee
                .point_handle(callee.semantics().entry_point())
                .expect("callee entry");
            let normal_exit = callee
                .point_handle(callee.semantics().normal_exit_point())
                .expect("normal exit");
            let exceptional_exit = callee
                .point_handle(callee.semantics().exceptional_exit_point())
                .expect("exceptional exit");
            for (kind, rule_kind, from, to) in [
                (
                    IcfgEdgeKind::Call,
                    CallFlowRuleKind::Call,
                    &call_point,
                    &entry,
                ),
                (
                    IcfgEdgeKind::NormalReturn,
                    CallFlowRuleKind::NormalReturn,
                    &normal_exit,
                    &normal,
                ),
                (
                    IcfgEdgeKind::ExceptionalReturn,
                    CallFlowRuleKind::ExceptionalReturn,
                    &exceptional_exit,
                    &exceptional,
                ),
            ] {
                let sink_point = if kind == IcfgEdgeKind::Call {
                    &normal
                } else {
                    to
                };
                let sink = plan
                    .sinks()
                    .find(|(_, sink)| sink.point() == sink_point && sink.carrier() == &touched)
                    .expect("global sink")
                    .0;
                assert!(
                    plan.call_rules_in_context(call, callee, rule_kind, None)
                        .any(|rule| {
                            rule.source == global
                                && rule.target == global
                                && rule.proof == ProofStatus::Proven
                                && rule.completeness == EvidenceCompleteness::Complete
                        })
                );
                let forward_edge = DataflowEdge::new(
                    kind,
                    Some(call),
                    from,
                    to,
                    &ProofStatus::Proven,
                    &EvidenceCompleteness::Complete,
                );
                let inverse_edge = DataflowEdge::new(
                    kind,
                    Some(call),
                    from,
                    to,
                    &ProofStatus::Proven,
                    &EvidenceCompleteness::Complete,
                );
                let mut forward_out = Facts(Vec::new());
                let fact =
                    ValueFlowFact::carrier_fact(source, global, ValueFlowUncertainty::empty());
                let mut inverse_out = Facts(Vec::new());
                let demand = BackwardValueFlowFact::Demand {
                    sink,
                    carrier: global,
                    phase: BackwardValueFlowPhase::BeforeEffects,
                    uncertainty: ValueFlowUncertainty::empty(),
                };
                match kind {
                    IcfgEdgeKind::Call => {
                        forward.call_flow(forward_edge, fact, &mut forward_out);
                        inverse.call_predecessor_flow(inverse_edge, demand, &mut inverse_out);
                    }
                    IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn => {
                        forward.return_flow(forward_edge, fact, &mut forward_out);
                        inverse.return_predecessor_flow(inverse_edge, demand, &mut inverse_out);
                    }
                    _ => unreachable!("known call/return transports only"),
                }
                assert!(forward_out.0.iter().any(|row| row.source() == Some(source)
                    && row.carrier() == Some(global)
                    && row.uncertainty().is_empty()));
                assert!(inverse_out.0.iter().any(|row| matches!(row,
                    BackwardValueFlowFact::Demand { carrier, uncertainty, .. }
                        if *carrier == global && uncertainty.is_empty())));
                if kind == IcfgEdgeKind::Call {
                    assert!(
                        inverse_out.0.iter().any(|row| row.source() == Some(source)
                            && row.sink() == Some(sink)
                            && row.uncertainty().is_empty()),
                        "known positive source still meets through the callee-entry path"
                    );
                }
            }
        }
    }
    #[test]
    #[hardwon(
        "#11031: global call callbacks rescanned snapshots, bindings and incomplete calls per fact"
    )]
    fn global_snapshot_completeness_is_folded_once_for_repeated_callbacks() {
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        let mut source = String::from(
            "class Holder { static int q; static void first() { q = 1; } static void second() { q = 2; } static void driver() { first(); first(); first(); }\n",
        );
        let mut names = vec![
            String::from("driver"),
            String::from("first"),
            String::from("second"),
        ];
        // The first call has two targets and a repeated first target. The
        // second is incomplete; the third deliberately has no binding.
        let mut edges = vec![(0, 0, 1), (0, 0, 2), (0, 0, 1), (0, 1, 1)];
        for index in 0..64 {
            let name = format!("spare{index:03}");
            source.push_str(&format!("static void {name}() {{ first(); }}\n"));
            names.push(name);
            edges.push((index + 3, 0, 1));
        }
        source.push_str("static void missing() {} }\n");
        names.push(String::from("missing"));
        let names = names.iter().map(String::as_str).collect::<Vec<_>>();
        let fixture = call_location_fixture(&source, &names, &edges);
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let missing = fixture
            .procedures
            .last()
            .expect("unmounted fixture procedure");
        let call = fixture.bindings[0].call();
        let incomplete_call = root
            .call_site_handle(root.semantics().call_sites()[1].id)
            .expect("incomplete fixture call");
        let unbound_call = root
            .call_site_handle(root.semantics().call_sites()[2].id)
            .expect("unbound fixture call");
        let global = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location)
                    if is_global_root_for_test(location.path().root()) =>
                {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee global");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source).expect("source key"),
            entry,
            ValueFlowObservationPhase::BeforeEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        for (partial, reverse) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut snapshots = fixture.snapshots[..fixture.snapshots.len() - 1].to_vec();
            if partial {
                assert_eq!(
                    snapshots[1].value().coverage(),
                    CandidateCoverage::Exhaustive
                );
                snapshots.push(ValueFlowInput::new(
                    snapshots[1].value().clone(),
                    SemanticInputStatus::Unknown,
                ));
            }
            let rows = snapshots.len();
            let mut bindings = fixture
                .bindings
                .iter()
                .map(|binding| {
                    ValueFlowInput::new(
                        binding.clone(),
                        if binding.call() == call {
                            SemanticInputStatus::Complete
                        } else {
                            SemanticInputStatus::Unknown
                        },
                    )
                })
                .collect::<Vec<_>>();
            if reverse {
                bindings.reverse();
            }
            let plan = ValueFlowPlan::try_new(
                root.clone(),
                snapshots,
                bindings,
                vec![source.clone()],
                Vec::new(),
            )
            .expect("many-snapshot plan");
            assert_eq!(
                plan.snapshot_completeness_for_test().construction_visits,
                rows
            );
            assert_eq!(
                plan.call_binding_index_for_test().construction_pair_visits,
                plan.binding_pairs_for_test().len()
            );
            assert_eq!(
                plan.call_binding_index_for_test()
                    .construction_ledger_visits,
                plan.incomplete_binding_calls_for_test().len()
            );
            assert!(plan.binding_pairs_for_test().len() > 64);
            assert!(plan.incomplete_binding_calls_for_test().len() >= 65);
            for (bound_call, targets) in &plan.call_binding_index_for_test().by_call {
                let positions = plan
                    .binding_pairs_for_test()
                    .iter()
                    .enumerate()
                    .filter(|(_, (candidate, _))| candidate == bound_call)
                    .map(|(position, _)| position)
                    .collect::<Vec<_>>();
                assert_eq!(
                    targets.positions.as_ref(),
                    positions.as_slice(),
                    "preserve authoritative order and duplicate positions"
                );
                assert_eq!(
                    targets.complete,
                    !plan
                        .incomplete_binding_calls_for_test()
                        .contains(bound_call)
                );
            }
            assert_eq!(
                plan.call_binding_index_for_test()
                    .by_call
                    .get(call)
                    .expect("target call")
                    .positions
                    .len(),
                3
            );
            assert!(
                plan.call_binding_index_for_test()
                    .by_call
                    .get(call)
                    .expect("target call")
                    .complete
            );
            assert!(
                !plan
                    .call_binding_index_for_test()
                    .by_call
                    .get(&incomplete_call)
                    .expect("incomplete call")
                    .complete
            );
            assert!(plan.has_binding_for_call(call));
            assert!(plan.has_binding_for_call(&incomplete_call));
            assert!(!plan.has_binding_for_call(&unbound_call));

            assert_eq!(
                plan.snapshot_completeness_for_test()
                    .by_artifact
                    .values()
                    .map(HashMap::len)
                    .sum::<usize>(),
                fixture.snapshots.len() - 1
            );
            assert!(!plan.snapshot_completeness_for_test().is_complete(missing));
            assert_eq!(
                plan.snapshot_completeness_for_test().is_complete(callee),
                !partial
            );
            assert_eq!(plan.snapshot_completeness_for_test().owned_artifact_keys, 1);
            let key = callee.artifact().key();
            let rematerialized_key = key.clone();
            assert_ne!(
                key.path().as_str().as_ptr(),
                rematerialized_key.path().as_str().as_ptr()
            );
            assert_eq!(
                plan.snapshot_completeness_for_test().is_complete_key(
                    &rematerialized_key,
                    callee.id(),
                    callee.interpretation(),
                ),
                !partial
            );
            assert!(!plan.snapshot_completeness_for_test().is_complete_key(
                &rematerialized_key,
                missing.id(),
                missing.interpretation(),
            ));
            let unknown_artifact = SemanticArtifactKey::new(
                key.mount(),
                brokk_bifrost_analysis::analyzer::semantic::WorkspaceRelativePath::new(
                    "unmounted.java",
                )
                .expect("relative path"),
                key.language(),
                key.revision(),
                key.adapter().clone(),
                key.ir_version(),
                key.configuration(),
                key.dependencies(),
            );
            assert!(!plan.snapshot_completeness_for_test().is_complete_key(
                &unknown_artifact,
                callee.id(),
                callee.interpretation(),
            ));
            let before = plan.snapshot_completeness_for_test().lookup_count();
            let owned_keys_before = plan.snapshot_completeness_for_test().owned_artifact_keys;
            let carrier = plan.carrier_id(&global).expect("global carrier");
            let fact = ValueFlowFact::carrier_fact(
                plan.sources().next().expect("source").0,
                carrier,
                ValueFlowUncertainty::empty(),
            );
            // Reference the authoritative arrays directly. This deliberately
            // uses full linear scans, not either derived lookup under test.
            let linear_replacement = |probe: &CallSiteHandle, kind: IcfgEdgeKind| {
                let rule_kind = match kind {
                    IcfgEdgeKind::CallToNormalContinuation => CallFlowRuleKind::NormalReturn,
                    IcfgEdgeKind::CallToExceptionalContinuation => {
                        CallFlowRuleKind::ExceptionalReturn
                    }
                    _ => unreachable!("continuations only"),
                };
                if plan.has_contextual_bindings()
                    || plan.incomplete_binding_calls_for_test().contains(probe)
                {
                    return (false, 0);
                }
                let mut examined = 0usize;
                for (_, target) in plan
                    .binding_pairs_for_test()
                    .iter()
                    .filter(|(candidate, _)| candidate == probe)
                {
                    examined += 1;
                    let mut found = false;
                    for (procedure, discovery) in plan
                        .snapshot_procedures_for_test()
                        .iter()
                        .zip(plan.snapshot_discoveries_for_test().iter())
                    {
                        if procedure.durable_key() == target.durable_key() {
                            found = true;
                            if !matches!(discovery, SnapshotDiscovery::Complete) {
                                return (false, examined);
                            }
                        }
                    }
                    if !found
                        || !plan.call_rules_for_test().iter().any(|rule| {
                            rule.call == *probe
                                && rule.callee == *target
                                && rule.kind == rule_kind
                                && rule.source == carrier
                                && rule.target == carrier
                                && matches!(rule.proof, ProofStatus::Proven)
                                && matches!(rule.completeness, EvidenceCompleteness::Complete)
                        })
                    {
                        return (false, examined);
                    }
                }
                (examined != 0, examined)
            };
            let mut total_examined = 0usize;
            for _ in 0..128 {
                for probe in [call, &incomplete_call, &unbound_call] {
                    for kind in [
                        IcfgEdgeKind::CallToNormalContinuation,
                        IcfgEdgeKind::CallToExceptionalContinuation,
                    ] {
                        let (replaces, examined) = linear_replacement(probe, kind);
                        assert_eq!(replaces, probe == call && !partial);
                        let call_row = root.semantics().call_site(probe.id()).expect("call row");
                        let point = root.point_handle(call_row.point).expect("call point");
                        let continuation = match kind {
                            IcfgEdgeKind::CallToNormalContinuation => call_row.normal_continuation,
                            IcfgEdgeKind::CallToExceptionalContinuation => {
                                call_row.exceptional_continuation
                            }
                            _ => unreachable!("call continuations only"),
                        }
                        .target()
                        .expect("real continuation target");
                        let target = root.point_handle(continuation).expect("continuation");
                        let before_examined = plan
                            .call_binding_index_for_test()
                            .target_examination_count();
                        let mut output = Facts(Vec::new());
                        ValueFlowProblem::new(&plan).call_to_return_flow(
                            DataflowEdge::new(
                                kind,
                                Some(probe),
                                &point,
                                &target,
                                &ProofStatus::Proven,
                                &EvidenceCompleteness::Complete,
                            ),
                            fact,
                            &mut output,
                        );
                        assert_eq!(
                            output.0.iter().any(|row| row.source() == fact.source()
                                && row.carrier() == Some(carrier)),
                            !replaces,
                            "linear specification: partial={partial}, reverse={reverse}, call={probe:?}, kind={kind:?}"
                        );
                        assert_eq!(
                            plan.call_binding_index_for_test()
                                .target_examination_count()
                                - before_examined,
                            examined,
                            "counts every indexed position dereferenced, not matches of a hidden full filter"
                        );
                        total_examined += examined;
                    }
                }
            }
            assert!(total_examined > 0 && total_examined <= 256 * 3);
            assert_eq!(
                plan.snapshot_completeness_for_test().lookup_count() - before,
                total_examined
            );
            assert_eq!(
                plan.call_binding_index_for_test()
                    .target_examination_count(),
                total_examined
            );
            assert_eq!(
                plan.call_binding_index_for_test().construction_pair_visits,
                plan.binding_pairs_for_test().len()
            );
            assert_eq!(
                plan.call_binding_index_for_test()
                    .construction_ledger_visits,
                plan.incomplete_binding_calls_for_test().len()
            );
            let pins = Arc::strong_count(root.artifact());
            let cloned_index = plan.call_binding_index_for_test().clone();
            assert_eq!(
                Arc::strong_count(root.artifact()),
                pins + plan.call_binding_index_for_test().by_call.len()
            );
            assert_eq!(
                cloned_index.by_call,
                plan.call_binding_index_for_test().by_call
            );
            assert_eq!(cloned_index.target_examination_count(), 0);
            drop(cloned_index);
            assert_eq!(Arc::strong_count(root.artifact()), pins);
            assert_eq!(
                plan.snapshot_completeness_for_test().owned_artifact_keys,
                owned_keys_before,
                "borrowed callback lookups materialize no owned artifact keys"
            );
            assert_eq!(
                plan.snapshot_completeness_for_test().construction_visits,
                rows,
                "callbacks never fold the snapshot domain again"
            );
            // A source-only replacement shares the frozen backbone, so it folds
            // neither the snapshot domain nor the call bindings again and
            // reads the same counters as the plan it overlays.
            let shared = plan
                .with_replaced_sources_and_edge_kills(
                    vec![source.clone()].into(),
                    Vec::new(),
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .expect("source overlay");
            assert!(shared.shares_backbone_for_test(&plan));
            assert_eq!(
                shared.snapshot_completeness_for_test().construction_visits,
                rows
            );
            assert_eq!(
                shared
                    .call_binding_index_for_test()
                    .construction_pair_visits,
                plan.binding_pairs_for_test().len()
            );
            // Full reconstruction builds a new backbone with fresh counters.
            let rebuilt = plan
                .rebuild_sources_and_edge_kills_for_test(
                    vec![source.clone()].into(),
                    Vec::new(),
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .expect("source reconstruction");
            assert!(!rebuilt.shares_backbone_for_test(&plan));
            assert_eq!(
                rebuilt.snapshot_completeness_for_test().construction_visits,
                rows
            );
            assert_eq!(rebuilt.snapshot_completeness_for_test().lookup_count(), 0);
            assert_eq!(
                rebuilt.call_binding_index_for_test().by_call,
                plan.call_binding_index_for_test().by_call
            );
            assert_eq!(
                rebuilt
                    .call_binding_index_for_test()
                    .target_examination_count(),
                0
            );
            assert_eq!(
                rebuilt
                    .call_binding_index_for_test()
                    .construction_pair_visits,
                plan.binding_pairs_for_test().len()
            );
            assert_eq!(
                rebuilt
                    .call_binding_index_for_test()
                    .construction_ledger_visits,
                plan.incomplete_binding_calls_for_test().len()
            );
            assert_eq!(
                plan.snapshot_completeness_for_test().by_artifact,
                rebuilt.snapshot_completeness_for_test().by_artifact
            );
            assert!(
                plan == rebuilt,
                "derived lookup counters do not affect input equality"
            );
            assert_eq!(
                plan.propagation_semantics_digest(),
                rebuilt.propagation_semantics_digest()
            );
            let union = ValueFlowPlan::union_observations(&[&plan, &rebuilt])
                .expect("matching snapshot domain");
            assert_eq!(
                union.snapshot_completeness_for_test().construction_visits,
                rows
            );
            assert_eq!(union.snapshot_completeness_for_test().lookup_count(), 0);
            assert_eq!(
                union.call_binding_index_for_test().by_call,
                plan.call_binding_index_for_test().by_call
            );
            assert_eq!(
                union
                    .call_binding_index_for_test()
                    .target_examination_count(),
                0
            );
            assert_eq!(
                union.call_binding_index_for_test().construction_pair_visits,
                plan.binding_pairs_for_test().len()
            );
            assert_eq!(
                union
                    .call_binding_index_for_test()
                    .construction_ledger_visits,
                plan.incomplete_binding_calls_for_test().len()
            );
            assert!(!union.snapshot_completeness_for_test().is_complete(missing));
            assert_eq!(
                union.snapshot_completeness_for_test().is_complete(callee),
                !partial
            );
            let mut call_heap =
                brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::default();
            plan.call_binding_index_for_test()
                .retained_heap(&mut call_heap);
            let call_heap_bytes = call_heap.total();
            assert_eq!(
                call_heap_bytes,
                plan.call_binding_index_for_test().retained_heap_bytes()
            );
            let call_table =
                brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<(
                    CallSiteHandle,
                    CallBindingTargets,
                )>(plan.call_binding_index_for_test().by_call.capacity());
            assert_eq!(
                call_heap_bytes - call_table,
                plan.binding_pairs_for_test().len() * std::mem::size_of::<usize>(),
                "one charged boxed position for every binding, including duplicates"
            );
            let mut heap =
                brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::default();
            plan.snapshot_completeness_for_test()
                .retained_heap(&mut heap);
            let heap_bytes = heap.total();
            assert_eq!(
                heap_bytes,
                plan.snapshot_completeness_for_test().retained_heap_bytes()
            );
            let table = brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<(
                SemanticArtifactKey,
                SnapshotProcedureCompletenessForTest,
            )>(plan.snapshot_completeness_for_test().by_artifact.capacity())
            .saturating_add(
                plan.snapshot_completeness_for_test()
                    .by_artifact
                    .values()
                    .map(|procedures| {
                        brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<(
                            (
                                brokk_bifrost_analysis::analyzer::semantic::ProcedureId,
                                brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation,
                            ),
                            bool,
                        )>(procedures.capacity())
                    })
                    .sum::<usize>(),
            );
            assert!(
                heap_bytes > table,
                "owned key paths and adapter names are charged too"
            );
        }
    }
    #[test]
    #[hardwon(
        "#11031: different global bypass ledgers shared propagation identity and observation union"
    )]
    fn incomplete_global_call_ledgers_separate_propagation_and_union() {
        use crate::dataflow::SemanticInputStatus::{Complete, Unknown};
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        let fixture = call_location_fixture(
            "class Holder { static int q;\n\
             static void first() { q = 1; }\n\
             static void driver() { first(); first(); } }\n",
            &["driver", "first"],
            &[(0, 0, 1), (0, 1, 1)],
        );
        let root = &fixture.procedures[0];
        let mut bindings = fixture.bindings.clone();
        bindings.sort_by(compare_bindings_for_test);
        let c0 = bindings[0].call();
        let c1 = bindings[1].call();
        assert_eq!(compare_calls(c0, c1), Ordering::Less);
        let global = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location)
                    if is_global_root_for_test(location.path().root()) =>
                {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee global");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source).expect("source key"),
            entry.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let build = |statuses: [SemanticInputStatus; 2], reverse| {
            let mut inputs = bindings
                .iter()
                .zip(statuses)
                .map(|(binding, status)| ValueFlowInput::new(binding.clone(), status))
                .collect::<Vec<_>>();
            if reverse {
                inputs.reverse();
            }
            ValueFlowPlan::try_new(
                root.clone(),
                // The caller's native call residuals legitimately follow binding
                // quality. Omit that snapshot so this boundary isolates plans
                // with identical snapshot evidence and different call ledgers.
                vec![fixture.snapshots[1].clone()],
                inputs,
                vec![source.clone()],
                Vec::new(),
            )
            .expect("global call plan")
        };
        let a = build([Unknown, Unknown], false);
        let b = build([Unknown, Complete], false);
        assert_eq!(a.discovery_status_for_test(), b.discovery_status_for_test());
        assert_eq!(
            a.first_incomplete_cause_for_test(),
            b.first_incomplete_cause_for_test()
        );
        assert!(matches!(a.first_incomplete_cause_for_test().as_ref(),
            Some(ValueFlowIncompleteCause::CallBinding { call, .. }
                | ValueFlowIncompleteCause::CallBindingCoverage { call, .. }
                | ValueFlowIncompleteCause::CallResolution { call, .. }) if call == c0));
        assert_eq!(
            a.discovery_complete_for_test(),
            b.discovery_complete_for_test()
        );
        assert_eq!(
            a.structural_discovery_complete_for_test(),
            b.structural_discovery_complete_for_test()
        );
        assert_eq!(
            a.non_snapshot_discovery_complete_for_test(),
            b.non_snapshot_discovery_complete_for_test()
        );
        assert_eq!(
            a.snapshot_discoveries_for_test(),
            b.snapshot_discoveries_for_test()
        );
        assert_eq!(a.local_rules_for_test(), b.local_rules_for_test());
        assert_eq!(a.call_rules_for_test(), b.call_rules_for_test());
        assert_eq!(a.carriers_for_test(), b.carriers_for_test());
        assert_eq!(a.binding_pairs_for_test(), b.binding_pairs_for_test());
        assert_eq!(
            a.fallback_profiles_for_test(),
            b.fallback_profiles_for_test()
        );
        assert_eq!(a.payload_calls_for_test(), b.payload_calls_for_test());
        assert_eq!(
            a.payload_projections_for_test(),
            b.payload_projections_for_test()
        );
        assert_eq!(
            a.snapshot_selection_domains_for_test(),
            b.snapshot_selection_domains_for_test()
        );
        assert_eq!(
            a.endpoint_discovery_complete_for_test(),
            b.endpoint_discovery_complete_for_test()
        );
        assert_eq!(
            a.ambiguous_dispatch_for_test(),
            b.ambiguous_dispatch_for_test()
        );
        assert_eq!(
            a.incomplete_binding_calls_for_test(),
            &[c0.clone(), c1.clone()]
        );
        assert_eq!(
            b.incomplete_binding_calls_for_test(),
            std::slice::from_ref(c0)
        );

        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        let callback = |plan: &ValueFlowPlan, kind| {
            let carrier = plan.carrier_id(&global).expect("global carrier");
            let fact = ValueFlowFact::carrier_fact(
                plan.sources().next().expect("source").0,
                carrier,
                ValueFlowUncertainty::empty(),
            );
            let point = root
                .point_handle(root.semantics().call_site(c1.id()).expect("call row").point)
                .expect("call point");
            let target = root
                .point_handle(match kind {
                    IcfgEdgeKind::CallToNormalContinuation => root.semantics().normal_exit_point(),
                    IcfgEdgeKind::CallToExceptionalContinuation => {
                        root.semantics().exceptional_exit_point()
                    }
                    _ => unreachable!("call continuations only"),
                })
                .expect("continuation");
            let mut output = Facts(Vec::new());
            ValueFlowProblem::new(plan).call_to_return_flow(
                DataflowEdge::new(
                    kind,
                    Some(c1),
                    &point,
                    &target,
                    &ProofStatus::Proven,
                    &EvidenceCompleteness::Complete,
                ),
                fact,
                &mut output,
            );
            output
                .0
                .iter()
                .any(|row| row.source() == fact.source() && row.carrier() == Some(carrier))
        };
        for kind in [
            IcfgEdgeKind::CallToNormalContinuation,
            IcfgEdgeKind::CallToExceptionalContinuation,
        ] {
            assert!(callback(&a, kind));
            assert!(!callback(&b, kind));
        }
        assert_ne!(
            a.propagation_semantics_digest(),
            b.propagation_semantics_digest()
        );
        assert!(!a.has_same_propagation_semantics(&b));
        assert!(!a.has_same_executable_owners(&b));
        assert!(!a.has_same_inputs(&b));
        assert!(!a.has_same_non_source_inputs(&b));
        assert!(a != b);
        let hash_trace = |plan: &ValueFlowPlan| {
            let mut trace = HashTrace::default();
            plan.hash(&mut trace);
            trace.0
        };
        assert_ne!(hash_trace(&a), hash_trace(&b));
        for plans in [[&a, &b], [&b, &a]] {
            assert!(matches!(
                ValueFlowPlan::union_observations(&plans),
                Err(ValueFlowPlanError::IncompatibleObservationUnion)
            ));
        }
        let reversed = build([Unknown, Unknown], true);
        assert_eq!(
            a.incomplete_binding_calls_for_test(),
            reversed.incomplete_binding_calls_for_test()
        );
        assert_eq!(
            a.propagation_semantics_digest(),
            reversed.propagation_semantics_digest()
        );
        assert!(a == reversed);
        let rebuild = |sources| {
            a.with_replaced_sources_and_edge_kills(
                sources,
                Vec::new(),
                &HashSet::default(),
                &HashSet::default(),
            )
            .expect("same-ledger reconstruction")
        };
        let reconstructed = rebuild(vec![source.clone()].into());
        assert!(a.has_same_inputs(&reconstructed));
        assert!(a.has_same_executable_owners(&reconstructed));
        assert_eq!(
            a.propagation_semantics_digest(),
            reconstructed.propagation_semantics_digest()
        );
        let extra = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 1, ValueFlowEventKind::Source)
                .expect("extra source key"),
            entry.clone(),
            ValueFlowObservationPhase::AfterEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let observed = rebuild(vec![source.clone(), extra].into());
        assert!(a.has_same_propagation_semantics(&observed));
        let union = ValueFlowPlan::union_observations(&[&a, &observed])
            .expect("equal-ledger observations share");
        assert_eq!(
            a.incomplete_binding_calls_for_test(),
            union.incomplete_binding_calls_for_test()
        );
        for kind in [
            IcfgEdgeKind::CallToNormalContinuation,
            IcfgEdgeKind::CallToExceptionalContinuation,
        ] {
            assert!(callback(&union, kind));
        }
        let empty = build([Complete, Complete], false);
        assert!(empty.incomplete_binding_calls_for_test().is_empty());
        let tag = b"incomplete_binding_calls";
        assert!(
            !empty
                .canonical_propagation_input_for_test()
                .windows(tag.len())
                .any(|bytes| bytes == tag)
        );
        assert!(
            !hash_trace(&empty)
                .windows(tag.len())
                .any(|bytes| bytes == tag)
        );
        assert!(
            a.canonical_propagation_input_for_test()
                .windows(tag.len())
                .any(|bytes| bytes == tag)
        );
        assert!(hash_trace(&a).windows(tag.len()).any(|bytes| bytes == tag));
    }

    mod sparse_overlay {
        use super::*;
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        #[derive(Default)]
        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }

        fn fixture() -> ValueFlowPlan {
            let base = value_flow_plan_from_source(
                "package fixture\nfunc run(left string, right string) string { return left }\n",
            );
            let root = base.root().clone();
            let point = root.point_handle(root.semantics().entry_point()).unwrap();
            let left =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 0).unwrap());
            let right =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap());
            let source = |ordinal, carrier| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Source)
                        .unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            };
            let mut sources =
                ValueFlowSources::from(vec![source(0, left), source(1, right.clone())]);
            let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
            let sinks = [
                ValueFlowObservationPhase::BeforeEffects,
                ValueFlowObservationPhase::AfterEffects,
            ]
            .into_iter()
            .enumerate()
            .map(|(ordinal, phase)| {
                ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(&point, ordinal as u32, ValueFlowEventKind::Sink)
                        .unwrap(),
                    point.clone(),
                    phase,
                    right.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
                .at_conditional_activation(list, None)
            })
            .collect();
            ValueFlowPlan::try_new(root, Vec::new(), Vec::new(), sources, sinks).unwrap()
        }

        fn evaluate(
            plan: &ValueFlowPlan,
            target: &ProgramPointHandle,
            kind: IcfgEdgeKind,
            fact: ValueFlowFact,
        ) -> Vec<ValueFlowFact> {
            let point = plan
                .root()
                .point_handle(plan.root().semantics().entry_point())
                .unwrap();
            let mut out = Facts::default();
            let problem = ValueFlowProblem::new(plan);
            let edge = DataflowEdge::new(
                kind,
                None,
                &point,
                target,
                &ProofStatus::Proven,
                &EvidenceCompleteness::Complete,
            );
            match kind {
                IcfgEdgeKind::Intraprocedural(
                    ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional,
                ) => problem.exceptional_flow(edge, fact, &mut out),
                IcfgEdgeKind::Intraprocedural(_) => problem.normal_flow(edge, fact, &mut out),
                IcfgEdgeKind::CallToNormalContinuation
                | IcfgEdgeKind::CallToExceptionalContinuation => {
                    problem.call_to_return_flow(edge, fact, &mut out)
                }
                IcfgEdgeKind::Call => problem.call_flow(edge, fact, &mut out),
                IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn => {
                    problem.return_flow(edge, fact, &mut out)
                }
            }
            out.0
        }

        fn input(plan: &ValueFlowPlan, parameter: u32) -> ValueFlowFact {
            ValueFlowFact::carrier_fact(
                ValueFlowSourceId::try_from_index(0).unwrap(),
                plan.carrier_id(&ValueFlowCarrier::Port(
                    ProcedurePortHandle::parameter(plan.root().clone(), parameter).unwrap(),
                ))
                .unwrap(),
                ValueFlowUncertainty::empty(),
            )
        }

        fn normal_target(plan: &ValueFlowPlan) -> (ProgramPointHandle, ControlEdgeKind) {
            let (_, edge) = plan
                .root()
                .semantics()
                .successor_edges(plan.root().semantics().entry_point())
                .next()
                .unwrap();
            (
                plan.root().point_handle(edge.target_point).unwrap(),
                edge.kind,
            )
        }

        #[test]
        fn activation_probe_ending_edge_must_be_a_successor_of_its_point() {
            let base = fixture();
            let (target, kind) = normal_target(&base);
            let entry = base.root().semantics().entry_point();
            let plan_with = |ending| {
                let mut sources = ValueFlowSources::from(
                    base.sources()
                        .map(|(_, spec)| spec.clone())
                        .collect::<Vec<_>>(),
                );
                let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
                let sinks = base
                    .sinks()
                    .map(|(_, spec)| spec.clone().at_conditional_activation(list, ending))
                    .collect();
                ValueFlowPlan::try_new(base.root().clone(), Vec::new(), Vec::new(), sources, sinks)
            };
            let plan = plan_with(Some((target.id(), kind))).unwrap();
            assert_eq!(
                plan.activation_probes_at(
                    &base.root().point_handle(entry).unwrap(),
                    ValueFlowObservationPhase::BeforeEffects
                )
                .count(),
                1
            );
            // The entry point is not its own successor in a straight-line body.
            assert_eq!(
                plan_with(Some((entry, kind))).unwrap_err(),
                ValueFlowPlanError::InvalidSourceActivation
            );
        }

        #[test]
        fn activation_probe_meets_covered_child_only_for_trigger_sources() {
            let base = fixture();
            let root = base.root().clone();
            let point = root.point_handle(root.semantics().entry_point()).unwrap();
            let left =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 0).unwrap());
            let right =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap());
            let child =
                project_carrier_for_test(&right, &[AccessSelector::Property("f".into())], 8)
                    .unwrap();
            let source = |ordinal, carrier| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Source)
                        .unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            };
            let mut sources = ValueFlowSources::from(vec![
                source(0, left.clone()),
                source(1, right.clone()),
                source(2, child.clone()),
            ]);
            let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
            let sink = ValueFlowSinkSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
                point.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                right.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
            .at_conditional_activation(list, None);
            let mut plan =
                ValueFlowPlan::try_new(root, Vec::new(), Vec::new(), sources, vec![sink]).unwrap();
            plan.set_endpoint_projections_for_test(true);
            let id = |carrier: &ValueFlowCarrier| plan.carrier_id(carrier).unwrap();
            let (right_id, child_id, left_id) = (id(&right), id(&child), id(&left));
            // The direct test agrees with the scan it replaces on every pair.
            for source in 0..plan.carriers().len() {
                let source = ValueFlowCarrierId::try_from_index(source).unwrap();
                let scanned = plan.source_carriers(source).collect::<HashSet<_>>();
                for candidate in 0..plan.carriers().len() {
                    let candidate = ValueFlowCarrierId::try_from_index(candidate).unwrap();
                    assert_eq!(
                        plan.source_carrier_covers(source, candidate),
                        scanned.contains(&candidate)
                    );
                }
            }
            assert!(plan.source_carrier_covers(right_id, child_id));
            let (target, kind) = normal_target(&plan);
            let meetings = |source: u32, carrier| {
                evaluate(
                    &plan,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    ValueFlowFact::carrier_fact(
                        ValueFlowSourceId::try_from_index(source as usize).unwrap(),
                        carrier,
                        ValueFlowUncertainty::empty(),
                    ),
                )
                .iter()
                .filter(|fact| fact.sink().is_some())
                .count()
            };
            // A trigger flow on the sink carrier or a covered child meets once.
            assert_eq!(meetings(0, right_id), 1);
            assert_eq!(meetings(0, child_id), 1);
            // A flow on an unrelated carrier, or from a non-trigger source, does not.
            assert_eq!(meetings(0, left_id), 0);
            assert_eq!(meetings(1, right_id), 0);
            assert_eq!(meetings(1, child_id), 0);
        }

        #[test]
        fn backward_solves_refuse_activation_probes_that_forward_solves_observe() {
            let plan = fixture();
            // A probe-only plan: no edge kills, no conditional sources.
            assert_eq!(plan.source_edge_kill_count(), 0);
            assert!(
                plan.sources()
                    .all(|(_, spec)| spec.activation_triggers().is_none())
            );
            assert!(plan.has_edge_kills());
            assert!(matches!(
                crate::value_flow::backward_client::backward_problem_without_captures_for_test(
                    &plan
                )
                .err(),
                Some(crate::value_flow::backward_client::BackwardValueFlowSolveError::EdgeKillsUnsupported)
            ));
            let (target, kind) = normal_target(&plan);
            assert_eq!(
                evaluate(
                    &plan,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    input(&plan, 1)
                )
                .iter()
                .filter(|fact| fact.sink().is_some())
                .count(),
                2
            );
        }

        #[test]
        fn probes_sharing_one_trigger_list_are_validated_through_that_list() {
            let base = fixture();
            // Both fixture probes share the one interned list; an invalid
            // shared list must still refuse the plan, and a valid one accept it.
            let plan_with = |trigger: usize| {
                let mut sources = ValueFlowSources::from(
                    base.sources()
                        .map(|(_, spec)| spec.clone())
                        .collect::<Vec<_>>(),
                );
                let list =
                    sources.intern_list(vec![ValueFlowSourceId::try_from_index(trigger).unwrap()]);
                let sinks = base
                    .sinks()
                    .map(|(_, spec)| spec.clone().at_conditional_activation(list, None))
                    .collect::<Vec<_>>();
                assert_eq!(sinks.len(), 2);
                ValueFlowPlan::try_new(base.root().clone(), Vec::new(), Vec::new(), sources, sinks)
            };
            assert!(plan_with(1).is_ok());
            assert_eq!(
                plan_with(2).unwrap_err(),
                ValueFlowPlanError::InvalidSourceActivation
            );
        }

        #[test]
        fn many_probes_sharing_one_trigger_list_union_to_one_remapped_list() {
            let base = fixture();
            let point = base.sources().next().unwrap().1.point().clone();
            let right = base.sources().nth(1).unwrap().1.carrier().clone();
            // Trigger on the second source so the remap is not the identity.
            let mut sources = ValueFlowSources::from(
                base.sources()
                    .map(|(_, spec)| spec.clone())
                    .collect::<Vec<_>>(),
            );
            let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(1).unwrap()]);
            let sinks = (0..64)
                .map(|ordinal| {
                    ValueFlowSinkSpec::new(
                        ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Sink)
                            .unwrap(),
                        point.clone(),
                        ValueFlowObservationPhase::BeforeEffects,
                        right.clone(),
                        ProofStatus::Proven,
                        EvidenceCompleteness::Complete,
                    )
                    .at_conditional_activation(list, None)
                })
                .collect();
            let plan =
                ValueFlowPlan::try_new(base.root().clone(), Vec::new(), Vec::new(), sources, sinks)
                    .unwrap();
            let union = ValueFlowPlan::union_observations(&[&plan, &plan.clone()]).unwrap();
            assert_eq!(union.sinks().len(), 64);
            let lists = union
                .sinks()
                .map(|(_, spec)| spec.conditional_activation().unwrap().0)
                .collect::<HashSet<_>>();
            assert_eq!(lists.len(), 1);
            let list = lists.into_iter().next().unwrap();
            assert_eq!(
                union.source_list_keys_for_test(list),
                plan.source_list_keys_for_test(list)
            );
            assert_eq!(union, plan);
            assert_eq!(union.public_fingerprint(), plan.public_fingerprint());
        }

        #[test]
        fn sliced_plan_refinement_recomputes_fallback_state_like_the_rebuild() {
            let base = fixture();
            let root = base.root().clone();
            let point = root.point_handle(root.semantics().entry_point()).unwrap();
            // `internal` is neither a root port nor a location, so the slice
            // can drop a rule into it; `right` is a root port and stays.
            let internal = ValueFlowCarrier::Value(
                root.value_handle(
                    root.semantics()
                        .values()
                        .iter()
                        .find(|value| !matches!(value.kind, SemanticValueKind::Parameter { .. }))
                        .unwrap()
                        .id,
                )
                .unwrap(),
            );
            let right =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap());
            let field = [AccessSelector::Property("f".into())];
            let internal_child = project_carrier_for_test(&internal, &field, 8).unwrap();
            let right_child = project_carrier_for_test(&right, &field, 8).unwrap();
            let source = |ordinal, carrier| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Source)
                        .unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            };
            let sources = ValueFlowSources::from(vec![
                source(0, internal.clone()),
                source(1, right.clone()),
                source(2, internal_child.clone()),
                source(3, right_child.clone()),
            ]);
            let sink = ValueFlowSinkSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
                point.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                right.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let mut plan =
                ValueFlowPlan::try_new(root, Vec::new(), Vec::new(), sources, vec![sink]).unwrap();
            let (left_id, right_id) = (
                plan.carrier_id(&internal).unwrap(),
                plan.carrier_id(&right).unwrap(),
            );
            // A rule into `internal` joins the two components but is irrelevant
            // to the sink on `right`, so the slice drops it.
            plan.set_local_rules_and_fallback_locations_for_test(vec![LocalFlowRule {
                point: point.clone(),
                event_index: 0,
                kind: ValueFlowRelationKind::Assignment,
                transfer: None,
                source: right_id,
                target: left_id,
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                policy_local: false,
                strong_update: false,
                direct_cell_overwrite: false,
                joins_same_event_alternative: false,
            }]);
            let sliced = plan.retain_flows_reaching(std::iter::empty());
            assert!(sliced.local_rules_for_test().is_empty());
            assert!(sliced.rules_sliced_for_test());
            let same_sources = || {
                ValueFlowSources::from(
                    sliced
                        .sources()
                        .map(|(_, spec)| spec.clone())
                        .collect::<Vec<_>>(),
                )
            };
            // Master recomputes fallback state from the retained rules on every
            // refinement; both S2a paths must give that result.
            let master = sliced
                .rebuild_sources_and_edge_kills_for_test(
                    same_sources(),
                    Vec::new(),
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .unwrap();
            assert!(
                !sliced.fallback_locations_eq_for_test(&master),
                "the slice must keep fallback state the rebuild recomputes"
            );
            let refined = sliced
                .with_replaced_sources_and_edge_kills(
                    same_sources(),
                    Vec::new(),
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .unwrap();
            assert!(refined.fallback_locations_eq_for_test(&master));
            assert_eq!(
                refined.fallback_profiles_for_test(),
                master.fallback_profiles_for_test()
            );
            assert_eq!(refined, master);
            // The refined backbone is canonical, so a second refinement shares it.
            let again = refined
                .with_replaced_sources_and_edge_kills(
                    same_sources(),
                    Vec::new(),
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .unwrap();
            assert!(again.shares_backbone_for_test(&refined));
            assert_eq!(again, master);
        }

        #[test]
        fn auto_direction_never_plans_probes_backward() {
            use crate::analyzer::semantic::{IcfgProvider, IcfgSnapshotLimits};
            use crate::dataflow::{
                DataflowDirection, DataflowDirectionRequest, DataflowQueryPlanConfig,
                DataflowRequest, SolverBudget,
            };
            use crate::value_flow::plan_value_flow_direction;
            let project = InlineTestProject::with_language(Language::Go)
                .file(
                    "flow.go",
                    "package fixture\nfunc run(left string, right string) string { return left }\n",
                )
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("flow.go"),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|segment| segment.name())
                        == Some("run")
                })
                .unwrap();
            let root = artifact.procedure_handle(procedure.id()).unwrap();
            let outcome = workspace
                .semantic_oracle_provider()
                .procedure_relations(
                    &root,
                    &OracleCallContext::empty(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let status = SemanticInputStatus::from_outcome(&outcome);
            let snapshot = outcome.available_value().cloned().unwrap();
            let point = root.point_handle(root.semantics().entry_point()).unwrap();
            let left =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 0).unwrap());
            let right =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap());
            // One probe-or-plain sink at the entry, fed by two entry sources:
            // the backward slice from the sink is smaller than the forward one.
            let plan_with = |probe: bool| {
                let source = |ordinal, carrier| {
                    ValueFlowSourceSpec::new(
                        ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Source)
                            .unwrap(),
                        point.clone(),
                        ValueFlowObservationPhase::BeforeEffects,
                        carrier,
                        ProofStatus::Proven,
                        EvidenceCompleteness::Complete,
                    )
                };
                let mut sources =
                    ValueFlowSources::from(vec![source(0, left.clone()), source(1, right.clone())]);
                let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
                let sink = ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    right.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                );
                let sink = if probe {
                    sink.at_conditional_activation(list, None)
                } else {
                    sink
                };
                ValueFlowPlan::try_new(
                    root.clone(),
                    vec![ValueFlowInput::new(snapshot.clone(), status)],
                    Vec::new(),
                    sources,
                    vec![sink],
                )
                .unwrap()
            };
            let provider = workspace.icfg_provider();
            let icfg = provider
                .snapshot(
                    &root,
                    IcfgSnapshotLimits::default(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .unwrap();
            let input = crate::dataflow::IcfgSolveInput::from_outcome(&icfg).unwrap();
            let direction = |plan: &ValueFlowPlan, requested| {
                let mut solver = SolverBudget::default();
                let request = DataflowRequest::new(&mut solver, &cancellation)
                    .with_query_plan_config(DataflowQueryPlanConfig::new(requested));
                plan_value_flow_direction(&request, plan, input.snapshot())
                    .map(|selected| selected.direction())
            };
            let plain = plan_with(false);
            let probes = plan_with(true);
            assert!(plain.discovery_complete() && probes.discovery_complete());
            // Without probes the cost model prefers backward here, so the
            // probe plan staying forward is the capability rule at work.
            assert_eq!(
                direction(&plain, DataflowDirectionRequest::Auto).unwrap(),
                DataflowDirection::Backward
            );
            assert_eq!(
                direction(&probes, DataflowDirectionRequest::Auto).unwrap(),
                DataflowDirection::Forward
            );
            assert!(direction(&probes, DataflowDirectionRequest::Backward).is_err());
            assert_eq!(
                direction(&probes, DataflowDirectionRequest::Forward).unwrap(),
                DataflowDirection::Forward
            );
            // The Auto selection is solvable, which backward would not be.
            let mut solver = SolverBudget::default();
            let mut request = DataflowRequest::new(&mut solver, &cancellation);
            let selected = plan_value_flow_direction(&request, &probes, input.snapshot()).unwrap();
            crate::value_flow::solve_value_flow_planned(
                &selected,
                &root,
                &provider,
                &probes,
                input,
                icfg.work(),
                crate::dataflow::WitnessRetentionLimits::disabled(),
                Default::default(),
                &mut budget,
                &mut request,
            )
            .expect("the forward plan solves");
        }

        #[test]
        fn probe_buffers_one_meeting_for_a_source_active_on_many_covered_children() {
            let base = fixture();
            let root = base.root().clone();
            let point = root.point_handle(root.semantics().entry_point()).unwrap();
            let left =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 0).unwrap());
            let right =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 1).unwrap());
            let children = (0..32)
                .map(|index| {
                    project_carrier_for_test(
                        &right,
                        &[AccessSelector::Property(format!("f{index}"))],
                        8,
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let source = |ordinal, carrier| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Source)
                        .unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            };
            let mut specs = vec![source(0, left), source(1, right.clone())];
            specs.extend(
                children
                    .iter()
                    .enumerate()
                    .map(|(index, child)| source(2 + index as u32, child.clone())),
            );
            let mut sources = ValueFlowSources::from(specs);
            let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
            let sink = ValueFlowSinkSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap(),
                point.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                right.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
            .at_conditional_activation(list, None);
            let mut plan =
                ValueFlowPlan::try_new(root, Vec::new(), Vec::new(), sources, vec![sink]).unwrap();
            plan.set_endpoint_projections_for_test(true);
            let trigger = ValueFlowSourceId::try_from_index(0).unwrap();
            let flows = children
                .iter()
                .map(|child| (trigger, plan.carrier_id(child).unwrap()))
                .collect::<Vec<_>>();
            let problem = ValueFlowProblem::new(&plan);
            let buffered = problem.buffered_probe_meetings_for_test(
                &point,
                ValueFlowObservationPhase::BeforeEffects,
                &flows,
            );
            // 32 covered children, one distinct (source, uncertainty) meeting.
            assert_eq!(buffered.len(), 1);
            // A non-covered flow with the same key does not shadow a covered one.
            let unrelated = plan.carrier_id(&plan.carriers()[0].clone()).unwrap();
            let mut mixed = vec![(trigger, unrelated)];
            mixed.extend(flows);
            let buffered = problem.buffered_probe_meetings_for_test(
                &point,
                ValueFlowObservationPhase::BeforeEffects,
                &mixed,
            );
            assert_eq!(buffered.len(), 1);
        }

        #[test]
        fn activation_after_effects_own_write_control() {
            let mut plan = fixture();
            let point = plan
                .root()
                .point_handle(plan.root().semantics().entry_point())
                .unwrap();
            let rule = LocalFlowRule {
                point,
                event_index: 0,
                kind: ValueFlowRelationKind::Assignment,
                transfer: None,
                source: input(&plan, 0).carrier().unwrap(),
                target: input(&plan, 1).carrier().unwrap(),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                policy_local: false,
                strong_update: false,
                direct_cell_overwrite: false,
                joins_same_event_alternative: false,
            };
            plan.set_local_rules_for_test(vec![rule]);
            let mut sources = ValueFlowSources::from(
                plan.sources()
                    .map(|(_, spec)| spec.clone())
                    .collect::<Vec<_>>(),
            );
            let triggers = sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
            let point = sources.specs[0].point().clone();
            let right = sources.specs[1].carrier().clone();
            let lifecycle = sources.push(
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, 2, ValueFlowEventKind::Source).unwrap(),
                    point,
                    ValueFlowObservationPhase::AfterEffects,
                    right,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
                .when_sources_reach(triggers),
            );
            let plan = plan
                .with_replaced_sources_and_edge_kills_shared_for_test(sources, Vec::new())
                .unwrap();
            let (target, kind) = normal_target(&plan);
            let overwritten = evaluate(
                &plan,
                &target,
                IcfgEdgeKind::Intraprocedural(kind),
                input(&plan, 1),
            );
            assert!(
                overwritten
                    .iter()
                    .any(|fact| fact.sink().is_some_and(|id| id.index() == 0))
            );
            assert!(
                !overwritten
                    .iter()
                    .any(|fact| fact.sink().is_some_and(|id| id.index() == 1))
            );
            assert!(
                overwritten
                    .iter()
                    .all(|fact| fact.source() != Some(lifecycle))
            );
            let copied = evaluate(
                &plan,
                &target,
                IcfgEdgeKind::Intraprocedural(kind),
                input(&plan, 0),
            );
            assert!(
                !copied
                    .iter()
                    .any(|fact| fact.sink().is_some_and(|id| id.index() == 0))
            );
            assert!(
                copied
                    .iter()
                    .any(|fact| fact.sink().is_some_and(|id| id.index() == 1))
            );
            assert!(
                copied
                    .iter()
                    .any(|fact| fact.source() == Some(lifecycle) && fact.carrier().is_some())
            );
        }

        #[test]
        fn activation_same_point_alias_introduction_is_not_recursive() {
            let mut plan = fixture();
            let mut sources = ValueFlowSources::from(
                plan.sources()
                    .map(|(_, spec)| spec.clone())
                    .collect::<Vec<_>>(),
            );
            let a = ValueFlowSourceId::try_from_index(0).unwrap();
            let b = ValueFlowSourceId::try_from_index(1).unwrap();
            let a_list = sources.intern_list(vec![a]);
            let b_list = sources.intern_list(vec![b]);
            sources.specs[1] = ValueFlowSourceSpec::new(
                sources.specs[1].key().clone(),
                sources.specs[1].point().clone(),
                ValueFlowObservationPhase::AfterEffects,
                sources.specs[1].carrier().clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
            .when_sources_reach(a_list);
            plan.map_sink_specs_for_test(|spec| {
                spec.clone().at_conditional_activation(b_list, None)
            });
            // Replace sources before using this probe list; no solve occurs in between.
            plan.set_source_lists_for_test(sources.lists.clone().into_lists());
            let plan = plan
                .with_replaced_sources_and_edge_kills_shared_for_test(sources, Vec::new())
                .unwrap();
            let (target, kind) = normal_target(&plan);
            let facts = evaluate(
                &plan,
                &target,
                IcfgEdgeKind::Intraprocedural(kind),
                input(&plan, 1),
            );
            assert!(
                facts
                    .iter()
                    .any(|fact| fact.source() == Some(b) && fact.carrier().is_some())
            );
            assert!(facts.iter().all(|fact| fact.sink().is_none()));
            // A terminal activation meeting never generates or propagates facts.
            let terminal = ValueFlowFact::meeting_fact(
                a,
                ValueFlowSinkId::try_from_index(0).unwrap(),
                ValueFlowUncertainty::empty(),
            );
            assert!(
                evaluate(
                    &plan,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    terminal
                )
                .is_empty()
            );
        }

        #[test]
        fn activation_normal_and_exceptional_continuations_preserve_eager_behavior() {
            let mut plan = fixture();
            let (target, kind) = normal_target(&plan);
            plan.map_sink_specs_for_test(|spec| {
                let (list, _) = spec.conditional_activation().unwrap();
                spec.clone()
                    .at_conditional_activation(list, Some((target.id(), kind)))
            });
            let exceptional = plan
                .root()
                .point_handle(plan.root().semantics().exceptional_exit_point())
                .unwrap();
            // Eager ending-edge kills do not filter call-continuation edges.
            for (target, kind) in [
                (&target, IcfgEdgeKind::CallToNormalContinuation),
                (&exceptional, IcfgEdgeKind::CallToExceptionalContinuation),
            ] {
                let facts = evaluate(&plan, target, kind, input(&plan, 1));
                assert_eq!(facts.iter().filter(|fact| fact.sink().is_some()).count(), 2);
            }
        }

        #[test]
        fn activation_edge_scoped_storage_end_keeps_exact_target_and_kind() {
            let mut plan = fixture();
            let (target, kind) = normal_target(&plan);
            plan.map_sink_specs_for_test(|spec| {
                let (list, _) = spec.conditional_activation().unwrap();
                spec.clone()
                    .at_conditional_activation(list, Some((target.id(), kind)))
            });
            let exceptional = plan
                .root()
                .point_handle(plan.root().semantics().exceptional_exit_point())
                .unwrap();
            assert_eq!(
                evaluate(
                    &plan,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    input(&plan, 1)
                )
                .iter()
                .filter(|fact| fact.sink().is_some())
                .count(),
                2
            );
            assert!(
                evaluate(
                    &plan,
                    &exceptional,
                    IcfgEdgeKind::Intraprocedural(kind),
                    input(&plan, 1)
                )
                .iter()
                .all(|fact| fact.sink().is_none())
            );
            assert!(
                evaluate(
                    &plan,
                    &target,
                    IcfgEdgeKind::Intraprocedural(ControlEdgeKind::Exceptional),
                    input(&plan, 1)
                )
                .iter()
                .all(|fact| fact.sink().is_none())
            );
        }

        #[test]
        fn source_overlay_equals_rebuild_and_shares_backbone() {
            let base = fixture();
            let mut sources = ValueFlowSources::from_parts(
                base.sources().map(|(_, spec)| spec.clone()).collect(),
                {
                    let mut lists = ValueFlowSourceLists::default();
                    for list in base.source_lists_for_test() {
                        lists.intern(list.to_vec());
                    }
                    lists
                },
            );
            let (target, kind) = normal_target(&base);
            let right = sources.specs[1].carrier().clone();
            let point = sources.specs[0].point().clone();
            sources.push(
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&point, 2, ValueFlowEventKind::Source).unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::AfterEffects,
                    right.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
                .when_sources_reach(ValueFlowSourceListId::try_from_index(0).unwrap()),
            );
            let kills = vec![ValueFlowEdgeKillSpec {
                call_to_return: false,
                point,
                target: target.id(),
                kind,
                carrier: right,
                sources: ValueFlowSourceListId::try_from_index(0).unwrap(),
                labels: None,
            }];
            let shared = base
                .with_replaced_sources_and_edge_kills_shared_for_test(
                    sources.clone(),
                    kills.clone(),
                )
                .unwrap();
            let rebuilt = base
                .rebuild_sources_and_edge_kills_for_test(
                    sources,
                    kills,
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .unwrap();
            assert!(base.shares_backbone_for_test(&shared));
            assert!(!base.shares_backbone_for_test(&rebuilt));
            assert_eq!(shared, rebuilt);
            assert_eq!(shared.public_fingerprint(), rebuilt.public_fingerprint());
            assert_eq!(
                shared.propagation_semantics_digest(),
                rebuilt.propagation_semantics_digest()
            );
            let (target, kind) = normal_target(&base);
            assert_eq!(
                evaluate(
                    &shared,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    input(&shared, 1)
                ),
                evaluate(
                    &rebuilt,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    input(&rebuilt, 1)
                )
            );
        }
        #[test]
        fn source_overlay_refuses_undeclared_carriers_and_missing_probe_lists() {
            let base = fixture();
            let specs = base
                .sources()
                .map(|(_, spec)| spec.clone())
                .collect::<Vec<_>>();
            assert_eq!(
                base.with_replaced_sources_and_edge_kills_shared_for_test(
                    ValueFlowSources::from(specs.clone()),
                    Vec::new()
                )
                .unwrap_err(),
                ValueFlowPlanError::InvalidSourceActivation
            );
            let mut sources = ValueFlowSources::from(specs);
            sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
            let value = base
                .root()
                .semantics()
                .values()
                .iter()
                .find(|value| !matches!(value.kind, SemanticValueKind::Parameter { .. }))
                .unwrap();
            let spec = &sources.specs[1];
            sources.specs[1] = ValueFlowSourceSpec::new(
                spec.key().clone(),
                spec.point().clone(),
                spec.phase(),
                ValueFlowCarrier::Value(base.root().value_handle(value.id).unwrap()),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            assert_eq!(
                base.with_replaced_sources_and_edge_kills_shared_for_test(sources, Vec::new())
                    .unwrap_err(),
                ValueFlowPlanError::MissingCarrier
            );
        }

        #[test]
        fn activation_probe_identity_and_union_use_source_keys() {
            let base = fixture();
            let mut specs = base
                .sources()
                .map(|(_, spec)| spec.clone())
                .collect::<Vec<_>>();
            specs.reverse();
            let mut sources = ValueFlowSources::from(specs);
            sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
            let list = sources.intern_list(vec![ValueFlowSourceId::try_from_index(1).unwrap()]);
            let sinks = base
                .sinks()
                .map(|(_, spec)| spec.clone().at_conditional_activation(list, None))
                .collect();
            let other =
                ValueFlowPlan::try_new(base.root().clone(), Vec::new(), Vec::new(), sources, sinks)
                    .unwrap();
            assert!(base.has_same_inputs(&other));
            assert_eq!(base.public_fingerprint(), other.public_fingerprint());
            assert_eq!(
                ValueFlowPlan::partition_observation_compatibility(&[&base, &other]),
                vec![vec![0, 1]]
            );
            let union = ValueFlowPlan::union_observations(&[&base, &other]).unwrap();
            assert_eq!(union.public_fingerprint(), base.public_fingerprint());
            let (target, kind) = normal_target(&union);
            assert_eq!(
                evaluate(
                    &union,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    input(&union, 1)
                )
                .iter()
                .filter(|fact| fact.sink().is_some())
                .count(),
                2
            );
        }
        #[test]
        fn source_rebuild_rebinds_probe_triggers_by_source_key() {
            let base = fixture();
            let point = base.sources().next().unwrap().1.point().clone();
            for refinement in [
                HashSet::default(),
                [(point, 0)].into_iter().collect::<HashSet<_>>(),
            ] {
                let mut specs = base
                    .sources()
                    .map(|(_, spec)| spec.clone())
                    .collect::<Vec<_>>();
                specs.reverse();
                let mut sources = ValueFlowSources::from(specs.clone());
                // Old list 0 names source A; replacement list 0 deliberately names B.
                sources.intern_list(vec![ValueFlowSourceId::try_from_index(0).unwrap()]);
                let rebuilt = base
                    .with_replaced_sources_and_edge_kills(
                        sources,
                        Vec::new(),
                        &refinement,
                        &HashSet::default(),
                    )
                    .unwrap();
                let (list, _) = rebuilt
                    .sinks()
                    .next()
                    .unwrap()
                    .1
                    .conditional_activation()
                    .unwrap();
                assert_eq!(
                    rebuilt.source_list_keys_for_test(list),
                    base.source_list_keys_for_test(
                        base.sinks()
                            .next()
                            .unwrap()
                            .1
                            .conditional_activation()
                            .unwrap()
                            .0
                    )
                );
                let (target, kind) = normal_target(&base);
                // In the new table A has insertion ID 1. B alone must not activate.
                let carrier = input(&rebuilt, 1).carrier().unwrap();
                let activated = evaluate(
                    &rebuilt,
                    &target,
                    IcfgEdgeKind::Intraprocedural(kind),
                    ValueFlowFact::carrier_fact(
                        ValueFlowSourceId::try_from_index(1).unwrap(),
                        carrier,
                        ValueFlowUncertainty::empty(),
                    ),
                );
                assert_eq!(
                    activated
                        .iter()
                        .filter(|fact| fact.sink().is_some())
                        .count(),
                    2
                );
                assert!(
                    evaluate(
                        &rebuilt,
                        &target,
                        IcfgEdgeKind::Intraprocedural(kind),
                        input(&rebuilt, 1)
                    )
                    .iter()
                    .all(|fact| fact.sink().is_none())
                );
                // Missing replacement lists are rebuilt, rather than indexed blindly.
                assert!(
                    base.with_replaced_sources_and_edge_kills(
                        ValueFlowSources::from(specs.clone()),
                        Vec::new(),
                        &refinement,
                        &HashSet::default()
                    )
                    .is_ok()
                );
                // Removing the source event named by a frozen probe is a typed refusal.
                specs.pop();
                assert_eq!(
                    base.with_replaced_sources_and_edge_kills(
                        ValueFlowSources::from(specs),
                        Vec::new(),
                        &refinement,
                        &HashSet::default()
                    )
                    .unwrap_err(),
                    ValueFlowPlanError::InvalidSourceActivation
                );
            }
        }
    }
}
