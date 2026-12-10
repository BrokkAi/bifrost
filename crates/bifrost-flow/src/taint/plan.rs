pub use brokk_bifrost_flow_lib::taint::plan::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::StableDigest;
    use crate::dataflow::UnmodeledCallBehavior;
    use crate::taint::*;
    use crate::value_flow::*;
    use brokk_bifrost_test_macros::hardwon;
    #[test]
    #[hardwon("#9925: a shared later-read witness masked an ordinary parameter source's positive")]
    fn source_qualified_origins_survive_actual_batch_member_order() {
        use super::super::{
            IcfgTaintSession, SourceClassId, TaintAttributionBudget, TaintFindingCollectionLimits,
        };
        use crate::dataflow::{
            DataflowRequest, SolverBudget, WitnessReconstructionLimits, WitnessRetentionLimits,
        };
        use crate::inline_project::InlineTestProject;
        use crate::value_flow::{
            ClosureLimits, ValueFlowCarrier, ValueFlowEventKey, discover_closure,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, ProcedurePortHandle, SemanticBudget, SemanticRequest,
            ValueFlowEndpoint,
        };
        use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};

        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn sink(_: u8) {} pub fn ordinary_supported(supported_source: u8) { sink(supported_source); }")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        crate::test_support::ensure_test_semantic_ir(&workspace);
        let cancellation = CancellationToken::default();
        let mut semantic = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("lib.rs"),
                &mut SemanticRequest::new(&mut semantic, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("ordinary_supported")
            })
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let closure = discover_closure(
            &workspace,
            &root,
            ClosureLimits { max_procedures: 32 },
            &mut semantic,
            &cancellation,
        )
        .unwrap();
        assert!(!closure.truncated);
        let call = &root.semantics().call_sites()[0];
        let argument = root.value_handle(call.arguments[0].value).unwrap();
        let read_point = closure
            .snapshots
            .iter()
            .find(|s| s.value().procedure() == &root)
            .unwrap()
            .value()
            .relations()
            .iter()
            .find(|r| r.target == ValueFlowEndpoint::Value(argument.clone()))
            .unwrap()
            .point()
            .clone();
        let entry = root.point_handle(root.semantics().entry_point()).unwrap();
        let sink_point = root.point_handle(call.point).unwrap();
        let universe = TaintUniverse::new(vec![SourceClassId::new("remote").unwrap()]).unwrap();
        let classes = universe.class_set(universe.classes()).unwrap();
        let make = |id: &str, later: bool| {
            let parameter =
                ValueFlowCarrier::Port(ProcedurePortHandle::parameter(root.clone(), 0).unwrap());
            let mut sources = (0..4)
                .map(|ordinal| {
                    ValueFlowSourceSpec::at_point(&entry, ordinal, parameter.clone()).unwrap()
                })
                .collect::<Vec<_>>();
            if later {
                sources.push(ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(&read_point, 5, ValueFlowEventKind::Source)
                        .unwrap(),
                    read_point.clone(),
                    ValueFlowObservationPhase::AfterEffects,
                    ValueFlowCarrier::for_value(argument.clone()),
                    brokk_bifrost_analysis::analyzer::semantic::ProofStatus::Proven,
                    brokk_bifrost_analysis::analyzer::semantic::EvidenceCompleteness::Complete,
                ));
            }
            let flow = ValueFlowPlan::with_call_behavior(
                root.clone(),
                closure.snapshots.clone(),
                closure.bindings.clone(),
                sources,
                vec![
                    ValueFlowSinkSpec::at_point(
                        &sink_point,
                        0,
                        ValueFlowCarrier::for_value(argument.clone()),
                    )
                    .unwrap(),
                ],
                UnmodeledCallBehavior::default(),
            )
            .unwrap();
            let sources = flow
                .sources()
                .map(|(id, spec)| {
                    TaintSourceBinding::new(
                        id,
                        classes.clone(),
                        SourceEventKey::new(spec.key().clone()),
                    )
                })
                .collect();
            let sinks = flow
                .sinks()
                .map(|(id, _)| TaintSinkBinding::new(id, classes.clone()))
                .collect();
            let key = TaintBatchCompatibilityKey::new(
                TaintPropagationSemanticsId::new(
                    &root.artifact().key().fingerprint(),
                    root.semantics().locator(),
                    &flow.propagation_semantics_digest(),
                    &StableDigest::from_array([0; 32]),
                    &StableDigest::from_array([0; 32]),
                ),
                universe.hash(),
            );
            TaintPolicyPlan::new(
                id,
                key,
                TaintAnalysisPlan::new(flow, universe.clone(), sources, sinks, vec![], vec![])
                    .unwrap(),
            )
            .unwrap()
        };
        let policies = [
            make("test.ordinary-supported-binder#root-0", false),
            make("test.poem-union-role-first#root-4", true),
            make("test.poem-union-role-last#root-4", true),
        ];
        for order in [[0, 1, 2], [2, 1, 0]] {
            let members = order.map(|i| &policies[i]);
            let batch =
                build_batch_for_test(policies[0].compatibility_for_test(), &members).unwrap();
            let plan = batch.analysis();
            let mut solver = SolverBudget::default();
            let mut attribution = TaintAttributionBudget::new(100000, 100000);
            let session = IcfgTaintSession::discover(
                plan.value_flow().root(),
                &workspace.icfg_provider(),
                plan,
                WitnessRetentionLimits::new(1).unwrap(),
                &mut SemanticBudget::default(),
                &mut DataflowRequest::new(&mut solver, &cancellation),
                64,
                WitnessReconstructionLimits::default(),
                TaintFindingCollectionLimits::new(128, 128, 10000, 10000, 16 * 1024 * 1024)
                    .unwrap(),
                &mut attribution,
            )
            .unwrap();
            let outcome = session
                .attribute_sources(
                    plan,
                    &mut DataflowRequest::new(&mut solver, &cancellation),
                    &mut attribution,
                )
                .unwrap();
            assert_eq!(outcome.source_coverage, None);
            assert!(outcome.report.is_complete());
            for projection in batch.projections() {
                for source in projection.sources() {
                    assert!(
                        outcome
                            .report
                            .findings()
                            .iter()
                            .flat_map(|f| f.origins().evidence())
                            .any(|e| e.origin() == source.origin() && e.has_certain_path()),
                        "missing qualified origin {:?} in {:?}",
                        source.origin(),
                        outcome.report
                    );
                }
            }
            assert_eq!(outcome.report.attribution_work(), attribution.work());
        }
    }
}
