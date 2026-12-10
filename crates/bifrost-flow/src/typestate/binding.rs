pub use brokk_bifrost_flow_api::typestate::binding::*;

#[cfg(test)]
mod analyzer_tests {
    use crate::analyzer::Language;
    use crate::analyzer::semantic::{
        AbstractObject, AccessPathRoot, CandidateCoverage, ControlEdgeKind, EvidenceCompleteness,
        ObjectCardinality, ProofStatus,
    };
    use crate::typestate::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#12769: self-transfer removed its own seed and hid a later violation")]
    fn self_transfer_keeps_source_seed_and_later_violation() {
        use crate::analyzer::semantic::{
            AbstractObject, AccessPathRoot, IcfgEdgeKind, ObjectCardinality, SemanticBudget,
            SemanticRequest,
        };
        use crate::cancellation::CancellationToken;
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::inline_project::InlineTestProject;
        use crate::typestate::*;
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "root.ts",
                "function root(value: object) { touch(value); }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("root.ts"),
                &mut SemanticRequest::new(
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                ),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| !p.call_sites().is_empty())
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let call = root.call_site_handle(procedure.call_sites()[0].id).unwrap();
        let object = AbstractObject::new(
            AccessPathRoot::Value(
                root.value_handle(procedure.call_sites()[0].arguments[0].value)
                    .unwrap(),
            ),
            ObjectCardinality::Singleton,
        )
        .unwrap();
        let class = TypestateSubjectClassKey::new("cookie").unwrap();
        let key = TypestateSubjectKey::for_object(class.clone(), &object);
        let protocol = ProtocolSpec::from_json(br#"{
          "schema_version":1,"states":["ready","marked","violated"],"initial_state":"ready",
          "accepting_states":["ready","marked"],"error_states":["violated"],
          "events":[{"id":"mark","observation":{"occurrence":{"type":"endpoint","phase":"after_normal_return"}}},{"id":"use","observation":{"occurrence":{"type":"endpoint","phase":"at_match"}}}],
          "transitions":[{"from":"ready","on":"mark","to":"marked"},{"from":"marked","on":"mark","to":"ready"},{"from":"ready","on":"use","to":"ready"},{"from":"marked","on":"use","to":"violated"}],"terminal_expectations":[],
          "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state","uncertainty":{"ambiguous_dispatch":"preserve_uncertainty","unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty","escape":"preserve_uncertainty","incomplete_analysis":"preserve_uncertainty"}}
        }"#).unwrap().compile().unwrap();
        let row = root.semantics().call_site(call.id()).unwrap();
        let call_point = root.point_handle(row.point).unwrap();
        let returned_point = root
            .point_handle(row.normal_continuation.target().unwrap())
            .unwrap();
        let exit = root.point_handle(procedure.normal_exit_point()).unwrap();
        let site =
            |point| TypestateObservationSite::program_point(point, TypestateBindingContext::root());
        let bindings = TypestateBindingPlan::try_new(
            &protocol,
            vec![BoundTypestateSubjectSpec::new(
                class,
                object,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![TypestateInitialSeedSpec::new(
                key.clone(),
                ProtocolStateKey::new("ready").unwrap(),
                site(call_point.clone()),
                TypestateObjectRole::MatchedValue,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![
                TypestateEventBindingSpec::new(
                    ProtocolEventKey::new("mark").unwrap(),
                    key.clone(),
                    TypestateObservationSite::call_site(
                        call.clone(),
                        TypestateBindingContext::root(),
                    ),
                    0,
                    TypestateObjectRole::NormalReturn,
                    TypestateBindingQuality::proven_unique(),
                ),
                TypestateEventBindingSpec::new(
                    ProtocolEventKey::new("use").unwrap(),
                    key.clone(),
                    site(exit.clone()),
                    0,
                    TypestateObjectRole::MatchedValue,
                    TypestateBindingQuality::proven_unique(),
                ),
            ],
            vec![],
        )
        .unwrap()
        .with_state_transfers(
            &protocol,
            vec![TypestateStateTransferSpec {
                call: call.clone(),
                source: Some(key.clone()),
                result: key,
            }],
        )
        .unwrap();
        assert_eq!(bindings.initial_seeds().len(), 1);
        #[derive(Default)]
        struct Facts(Vec<TypestateFact>);
        impl DataflowOutput<TypestateFact> for Facts {
            fn emit(&mut self, fact: TypestateFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        let problem = TypestateFlowProblem::try_new(&protocol, &bindings).unwrap();
        let proof = ProofStatus::Proven;
        let complete = EvidenceCompleteness::Complete;
        let mut returned = Facts::default();
        problem.normal_flow(
            DataflowEdge::new(
                IcfgEdgeKind::Intraprocedural(crate::analyzer::semantic::ControlEdgeKind::Normal),
                None,
                &call_point,
                &returned_point,
                &proof,
                &complete,
            ),
            TypestateFact::zero(),
            &mut returned,
        );
        // Applying the return event twice toggles marked back to ready.
        let states = returned
            .0
            .iter()
            .filter_map(|fact| fact.protocol_state())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            states,
            [protocol
                .state_id(&ProtocolStateKey::new("marked").unwrap())
                .unwrap()]
            .into_iter()
            .collect()
        );
        let mut observed = Facts::default();
        for fact in returned.0 {
            problem.normal_flow(
                DataflowEdge::new(
                    IcfgEdgeKind::Intraprocedural(
                        crate::analyzer::semantic::ControlEdgeKind::Normal,
                    ),
                    None,
                    &exit,
                    &exit,
                    &proof,
                    &complete,
                ),
                fact,
                &mut observed,
            );
        }
        assert!(
            observed.0.iter().any(|fact| fact.violation().is_some()),
            "{:?}",
            observed.0
        );
    }

    #[test]
    #[hardwon(
        "#13098: composition applied events to abstained facts while the ICFG solver skipped them"
    )]
    fn abstained_event_keeps_the_same_state_in_both_solvers() {
        use crate::analyzer::semantic::{
            AbstractObject, AccessPathRoot, IcfgEdgeKind, ObjectCardinality, SemanticBudget,
            SemanticRequest,
        };
        use crate::cancellation::CancellationToken;
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::inline_project::InlineTestProject;
        use crate::taint::compose::ComposeLabels;
        use crate::typestate::*;
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "root.ts",
                "function root(value: object) { touch(value); }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("root.ts"),
                &mut SemanticRequest::new(
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                ),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| !procedure.call_sites().is_empty())
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let object = AbstractObject::new(
            AccessPathRoot::Value(
                root.value_handle(procedure.call_sites()[0].arguments[0].value)
                    .unwrap(),
            ),
            ObjectCardinality::Singleton,
        )
        .unwrap();
        let class = TypestateSubjectClassKey::new("cookie").unwrap();
        let key = TypestateSubjectKey::for_object(class.clone(), &object);
        let protocol = ProtocolSpec::from_json(
            br#"{
          "schema_version":1,"states":["insecure","violated"],"initial_state":"insecure",
          "accepting_states":["insecure"],"error_states":["violated"],
          "events":[{"id":"seal","observation":{"occurrence":{"type":"endpoint","phase":"at_match"}}}],
          "transitions":[{"from":"insecure","on":"seal","to":"violated"}],"terminal_expectations":[],
          "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state","uncertainty":{"ambiguous_dispatch":"preserve_uncertainty","unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty","escape":"preserve_uncertainty","incomplete_analysis":"preserve_uncertainty"}}
        }"#,
        )
        .unwrap()
        .compile()
        .unwrap();
        let exit = root.point_handle(procedure.normal_exit_point()).unwrap();
        let bindings = TypestateBindingPlan::try_new(
            &protocol,
            vec![BoundTypestateSubjectSpec::new(
                class,
                object,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![],
            vec![TypestateEventBindingSpec::new(
                ProtocolEventKey::new("seal").unwrap(),
                key,
                TypestateObservationSite::program_point(
                    exit.clone(),
                    TypestateBindingContext::root(),
                ),
                0,
                TypestateObjectRole::MatchedValue,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![],
        )
        .unwrap();
        let subject = bindings.subjects()[0].id();
        let insecure = protocol
            .state_id(&ProtocolStateKey::new("insecure").unwrap())
            .unwrap();
        let violated = protocol
            .state_id(&ProtocolStateKey::new("violated").unwrap())
            .unwrap();
        let uncertainty =
            TypestateUncertaintySet::default().with(TypestateUncertainty::IncompleteAnalysis);
        let problem = TypestateFlowProblem::try_new(&protocol, &bindings).unwrap();
        let labels = TypestateComposeLabels::new(&protocol, &bindings);
        let function = TypestateComposeFunction::event(bindings.event_bindings()[0].id());
        let proof = ProofStatus::Proven;
        let complete = EvidenceCompleteness::Complete;
        #[derive(Default)]
        struct Facts(Vec<TypestateFact>);
        impl DataflowOutput<TypestateFact> for Facts {
            fn emit(&mut self, fact: TypestateFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        let apply = |fact: TypestateFact| {
            let mut icfg = Facts::default();
            problem.normal_flow(
                DataflowEdge::new(
                    IcfgEdgeKind::Intraprocedural(ControlEdgeKind::Normal),
                    None,
                    &exit,
                    &exit,
                    &proof,
                    &complete,
                ),
                fact,
                &mut icfg,
            );
            let composed = labels.apply(&function, &TypestateComposeFact::new([fact]));
            (icfg.0, composed.alternatives().to_vec())
        };
        let project = |facts: &[TypestateFact]| {
            let mut states = facts
                .iter()
                .filter_map(|fact| fact.state_observation())
                .map(|(_, state, uncertainty, abstained)| (state, uncertainty, abstained))
                .collect::<Vec<_>>();
            let mut violations = facts
                .iter()
                .filter_map(|fact| {
                    fact.violation()
                        .map(|violation| (violation.from(), violation.to(), fact.abstained()))
                })
                .collect::<Vec<_>>();
            states.sort();
            violations.sort();
            (states, violations)
        };
        let live =
            TypestateFact::summary_state(bindings.hash(), subject, insecure, uncertainty, false);
        let (icfg_live, composed_live) = apply(live);
        assert_eq!(
            project(&icfg_live),
            project(&composed_live),
            "a live fact must take seal in both solvers: icfg {icfg_live:?} composition {composed_live:?}"
        );
        assert!(
            project(&icfg_live)
                .0
                .iter()
                .any(|(state, _, abstained)| { *state == violated && !*abstained }),
            "seal moves a live insecure fact to violated: {icfg_live:?}"
        );
        assert!(
            !project(&icfg_live).1.is_empty(),
            "the error transition is a violation in both solvers: {icfg_live:?}"
        );
        let frozen =
            TypestateFact::summary_state(bindings.hash(), subject, insecure, uncertainty, true);
        let (icfg_frozen, composed_frozen) = apply(frozen);
        assert_eq!(
            project(&icfg_frozen),
            project(&composed_frozen),
            "abstained input diverged: icfg {icfg_frozen:?} composition {composed_frozen:?}"
        );
        assert_eq!(
            project(&icfg_frozen).0,
            vec![(insecure, uncertainty, true)],
            "seal must leave the abstained state frozen: {icfg_frozen:?}"
        );
        assert!(
            project(&icfg_frozen).1.is_empty(),
            "an abstained fact must not gain a violation: {icfg_frozen:?}"
        );
    }

    #[test]
    #[hardwon(
        "#12769: later transfer removed an earlier acquisition seed and hid a preceding violation"
    )]
    fn later_transfer_preserves_earlier_acquisition_and_violation() {
        use crate::analyzer::semantic::{
            AbstractObject, AccessPathRoot, IcfgEdgeKind, ObjectCardinality, SemanticBudget,
            SemanticRequest,
        };
        use crate::cancellation::CancellationToken;
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::inline_project::InlineTestProject;
        use crate::typestate::*;
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file(
                "root.ts",
                "function root(value: object) { touch(value); }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("root.ts"),
                &mut SemanticRequest::new(
                    &mut SemanticBudget::default(),
                    &CancellationToken::default(),
                ),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| !p.call_sites().is_empty())
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let call = root.call_site_handle(procedure.call_sites()[0].id).unwrap();
        let object = AbstractObject::new(
            AccessPathRoot::Value(
                root.value_handle(procedure.call_sites()[0].arguments[0].value)
                    .unwrap(),
            ),
            ObjectCardinality::Singleton,
        )
        .unwrap();
        let class = TypestateSubjectClassKey::new("cookie").unwrap();
        let key = TypestateSubjectKey::for_object(class.clone(), &object);
        let protocol = ProtocolSpec::from_json(br#"{
          "schema_version":1,"states":["ready","violated"],"initial_state":"ready",
          "accepting_states":["ready"],"error_states":["violated"],
          "events":[{"id":"use","observation":{"occurrence":{"type":"endpoint","phase":"at_match"}}}],
          "transitions":[{"from":"ready","on":"use","to":"violated"}],"terminal_expectations":[],
          "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state","uncertainty":{"ambiguous_dispatch":"preserve_uncertainty","unknown_call":"preserve_uncertainty","external_call":"preserve_uncertainty","escape":"preserve_uncertainty","incomplete_analysis":"preserve_uncertainty"}}
        }"#).unwrap().compile().unwrap();
        let entry = root.point_handle(procedure.entry_point()).unwrap();
        let site =
            |point| TypestateObservationSite::program_point(point, TypestateBindingContext::root());
        let source_class = TypestateSubjectClassKey::new("source").unwrap();
        let source_key = TypestateSubjectKey::for_object(source_class.clone(), &object);
        let bindings = TypestateBindingPlan::try_new(
            &protocol,
            vec![
                BoundTypestateSubjectSpec::new(
                    class,
                    object.clone(),
                    TypestateBindingQuality::proven_unique(),
                ),
                BoundTypestateSubjectSpec::new(
                    source_class,
                    object,
                    TypestateBindingQuality::proven_unique(),
                ),
            ],
            vec![TypestateInitialSeedSpec::new(
                key.clone(),
                ProtocolStateKey::new("ready").unwrap(),
                site(entry.clone()),
                TypestateObjectRole::MatchedValue,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![TypestateEventBindingSpec::new(
                ProtocolEventKey::new("use").unwrap(),
                key.clone(),
                site(entry.clone()),
                0,
                TypestateObjectRole::MatchedValue,
                TypestateBindingQuality::proven_unique(),
            )],
            vec![],
        )
        .unwrap()
        .with_state_transfers(
            &protocol,
            vec![TypestateStateTransferSpec {
                call,
                source: Some(source_key),
                result: key,
            }],
        )
        .unwrap();
        assert_eq!(bindings.initial_seeds().len(), 1);
        #[derive(Default)]
        struct Facts(Vec<TypestateFact>);
        impl DataflowOutput<TypestateFact> for Facts {
            fn emit(&mut self, fact: TypestateFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        let problem = TypestateFlowProblem::try_new(&protocol, &bindings).unwrap();
        let proof = ProofStatus::Proven;
        let complete = EvidenceCompleteness::Complete;
        let mut seeded = Facts::default();
        problem.normal_flow(
            DataflowEdge::new(
                IcfgEdgeKind::Intraprocedural(crate::analyzer::semantic::ControlEdgeKind::Normal),
                None,
                &entry,
                &entry,
                &proof,
                &complete,
            ),
            TypestateFact::zero(),
            &mut seeded,
        );
        assert!(
            seeded.0.iter().any(|fact| fact.violation().is_some()),
            "{:?}",
            seeded.0
        );
    }

    #[test]
    #[hardwon("#11577: tied coverage groups changed binding identity with input order")]
    fn tied_coverage_groups_have_canonical_binding_identity() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticRequest,
        };
        let project = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file("main.rs", "pub fn root() { let value = 1; }")
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let cancellation = CancellationToken::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("main.rs"),
                &mut SemanticRequest::new(&mut SemanticBudget::default(), &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let site = TypestateObservationSite::program_point(
            procedure
                .point_handle(procedure.semantics().entry_point())
                .unwrap(),
            TypestateBindingContext::root(),
        );
        let subject = BoundTypestateSubjectSpec::new(
            "resource".parse().unwrap(),
            AbstractObject::new(
                AccessPathRoot::Value(
                    procedure
                        .value_handle(procedure.semantics().values()[0].id)
                        .unwrap(),
                ),
                ObjectCardinality::Singleton,
            )
            .unwrap(),
            TypestateBindingQuality::proven_unique(),
        );
        let protocol = crate::typestate::protocol::ProtocolSpec::from_json(
            br#"{
            "schema_version":1,"states":["open"],"initial_state":"open",
            "accepting_states":["open"],"error_states":[],"events":[],
            "transitions":[],"terminal_expectations":[],
            "semantics":{"analysis_mode":"may","unmatched_event":"preserve_state",
                "uncertainty":{"ambiguous_dispatch":"abstain","unknown_call":"abstain",
                    "external_call":"abstain","escape":"abstain","incomplete_analysis":"abstain"}}
        }"#,
        )
        .unwrap()
        .compile()
        .unwrap();
        let groups = [CandidateCoverage::Exhaustive, CandidateCoverage::Open].map(|coverage| {
            CoverageCandidateGroupSpec {
                subject: subject.key().clone(),
                site: site.clone(),
                phase: CoverageCandidatePhase::AfterNormalReturn,
                candidates: vec![CoverageCandidateSpec {
                    event: "close".into(),
                    semantic_effect: None,
                    quality: TypestateBindingQuality::new(
                        ProofStatus::Proven,
                        EvidenceCompleteness::Complete,
                        TypestateBindingMultiplicity::new(coverage, 1).unwrap(),
                    ),
                    alias_derived: false,
                    role: TypestateObjectRole::Receiver,
                }],
            }
        });
        let build = |groups| {
            TypestateBindingPlan::try_new_with_coverage(
                &protocol,
                vec![subject.clone()],
                vec![],
                TypestateEventBindings {
                    events: vec![],
                    templates: vec![],
                },
                vec![],
                vec![],
                TypestateCoverageSpec {
                    candidate_groups: groups,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let forward = build(groups.to_vec());
        let reverse = build(groups.into_iter().rev().collect());
        assert_eq!(forward.hash(), reverse.hash());
        assert_eq!(forward.canonical_bytes(), reverse.canonical_bytes());
        assert_eq!(forward.coverage_candidate_groups().len(), 2);
    }
}
