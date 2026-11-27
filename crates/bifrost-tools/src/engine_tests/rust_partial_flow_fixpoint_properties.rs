#[cfg(test)]
pub(crate) mod tests {
    //! Direct checks of the partial-flow fixpoint over small Rust procedures, with
    //! the relation snapshot taken from the workspace oracle.

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::ExtraObservation;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::ExtraPhase;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::ExtraTarget;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::PartialFlowOutcome;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::ProcedurePartialFlows;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::SEED_EVENT;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::compute_partial_flows as compute_requested_partial_flows;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::compute_partial_flows_with;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::input_port_seed;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::parse_time_partial_flows;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::HeapSelector;

    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::PartialFlowPort;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::AccessPathTail;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::model::OracleCallContext;

    use brokk_bifrost_analysis::analyzer::semantic::ir::artifact::ProcedureHandle;

    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticBudget;

    use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticRequest;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::value_flow::ValueFlowEndpoint;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::traits::ValueFlowOracle;

    use brokk_bifrost_analysis::analyzer::semantic::oracle::value_flow::ValueFlowSnapshot;

    use brokk_bifrost_core::analyzer::config::AnalyzerConfig;

    use brokk_bifrost_core::analyzer::model::Language;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::cancellation::CancellationToken;

    fn procedure_and_snapshot(source: &str, name: &str) -> (ProcedureHandle, ValueFlowSnapshot) {
        procedure_and_snapshot_in(Language::Rust, "lib.rs", source, name)
    }

    fn procedure_and_snapshot_in(
        language: Language,
        path: &str,
        source: &str,
        name: &str,
    ) -> (ProcedureHandle, ValueFlowSnapshot) {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let file = project.file(path);
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = analyzer
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("Rust semantic materialization runs")
            .available_value()
            .cloned()
            .expect("Rust semantic artifact is available");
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
                    == Some(name)
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("the named procedure");
        let oracle = analyzer.semantic_oracle_provider();
        let mut budget = SemanticBudget::default();
        let snapshot = oracle
            .procedure_relations(
                &procedure,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("value-flow relation query runs")
            .available_value()
            .cloned()
            .expect("value-flow relation query retains its snapshot");
        (procedure, snapshot)
    }

    /// Every flow as `(from, to)` ports, so that assertions name ports rather
    /// than their table positions.
    fn port_flows(result: &ProcedurePartialFlows) -> Vec<(&PartialFlowPort, &PartialFlowPort)> {
        result
            .flows
            .iter()
            .map(|flow| {
                (
                    &result.ports[flow.from.index()],
                    &result.ports[flow.to.index()],
                )
            })
            .collect()
    }

    /// The head of the named procedure, projected by the parse-time writer's path:
    /// the projection's own outcome decides whether the snapshot is used.
    fn parse_time_flows(source: &str, name: &str) -> ProcedurePartialFlows {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", source)
            .build();
        let file = project.file("lib.rs");
        let analyzer = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut materialization_budget = SemanticBudget::default();
        let artifact = analyzer
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut materialization_budget, &cancellation),
            )
            .expect("Rust semantic materialization runs")
            .available_value()
            .cloned()
            .expect("Rust semantic artifact is available");
        let source: std::sync::Arc<str> = std::sync::Arc::from(source);
        let prepared =
            crate::engine_tests::rust_analyzer_store_semantic_ir_tests::rust_departing_root_tests::prepare(&file, &source);
        let mut flows = parse_time_partial_flows(&artifact, &prepared, &cancellation)
            .expect("the projection is not cancelled");
        let index = artifact
            .procedures()
            .iter()
            .position(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some(name)
            })
            .expect("the named procedure");
        flows.swap_remove(index)
    }

    fn compute_partial_flows(
        procedure: &ProcedureHandle,
        snapshot: &ValueFlowSnapshot,
    ) -> ProcedurePartialFlows {
        let mut budget = SemanticBudget::default();
        let cancellation = CancellationToken::new();
        compute_requested_partial_flows(
            procedure,
            snapshot,
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
    }

    fn partial_flows(source: &str, name: &str) -> ProcedurePartialFlows {
        let (procedure, snapshot) = procedure_and_snapshot(source, name);
        compute_partial_flows(&procedure, &snapshot)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15472: retiring local carriers must preserve eager flow rows across control, capture and storage boundaries"
    )]
    fn producer_carrier_lifetime_preserves_complete_eager_output() {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::compare_producer_partial_flows;
        use std::fmt::Write;

        // Each of the six diamonds adds independent crossed-call classes.
        let mut wide = String::from(
            "fn h(v: u32) -> u32 { v } fn run(x: u32, mask: u32) -> u32 { let retained = h(x);",
        );
        for branch in 0..6 {
            write!(
                wide,
                "if mask & (1 << {branch}) != 0 {{ h(0); }} else {{ h(1); }}"
            )
            .unwrap();
        }
        wide.push_str("retained }");
        let mut switch = String::from(
            "fn h(v: u32) -> u32 { v } fn run(x: u32, label: u32) -> u32 { let retained = h(x); match h(label) {",
        );
        for label in 0..24 {
            write!(switch, "{label} => h({label}),").unwrap();
        }
        switch.push_str("_ => h(label) }; retained }");
        let cases = [
            (
                "wide successor fan-out",
                Language::Rust,
                "lib.rs",
                switch.as_str(),
            ),
            (
                "loop and diamond",
                Language::Rust,
                "lib.rs",
                "fn h(v: u32) -> u32 { v } fn run(x: u32, mut n: u32) -> u32 { let retained = h(x); while n > 0 { if n == 1 { return retained; } h(n); n -= 1; } h(retained) }",
            ),
            (
                "closure capture",
                Language::Rust,
                "lib.rs",
                "fn h(v: u32) -> u32 { v } fn run(x: u32) -> u32 { let retained = h(x); let closure = || retained; h(0); closure() }",
            ),
            (
                "return output and aliased abstract location",
                Language::Rust,
                "lib.rs",
                "struct State { value: u32 } fn h(v: u32) -> u32 { v } fn run(state: &mut State, x: u32) -> u32 { let retained = h(x); let alias = &mut *state; alias.value = retained; h(0); alias.value }",
            ),
            (
                "await and return",
                Language::Rust,
                "lib.rs",
                "async fn h(v: u32) -> u32 { v } async fn run(x: u32) -> u32 { let retained = h(x).await; h(0).await; retained }",
            ),
            (
                "yield and return",
                Language::JavaScript,
                "a.js",
                "function h(v) { return v; } function* run(x) { const saved = h(x); yield h(0); return saved; }",
            ),
            (
                "live through exception and late exit ports",
                Language::JavaScript,
                "a.js",
                "function h(v) { return v; } function run(x, flag) { const saved = h(x); try { if (flag) h(flag); } catch (e) { throw saved; } return saved; }",
            ),
            (
                "widened crossed classes",
                Language::Rust,
                "lib.rs",
                wide.as_str(),
            ),
        ];
        for (case, language, path, source) in cases {
            let (procedure, snapshot) = procedure_and_snapshot_in(language, path, source, "run");
            let [(reference, _), (actual, _)] =
                compare_producer_partial_flows(&procedure, &snapshot, usize::MAX);
            assert_eq!(reference.outcome, PartialFlowOutcome::Complete, "{case}");
            assert!(!reference.flows.is_empty(), "{case}");
            if case == "widened crossed classes" {
                assert!(
                    reference
                        .flows
                        .iter()
                        .any(|flow| { flow.crossed.iter().any(|calls| calls.len() > 6) }),
                    "an exact comparison must include a widened path class"
                );
            }
            assert_eq!(actual, reference, "{case}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15472: a call chain carried dead local facts quadratically and delayed a cold production query"
    )]
    fn producer_carrier_lifetime_scales_and_preserves_a_truncated_prefix() {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::compare_producer_partial_flows;
        use std::fmt::Write;

        let mut previous_visits = None;
        for calls in [325, 650, 1300] {
            let mut source = String::from(
                "fn h(a: usize, b: usize) -> usize { a.wrapping_add(b) } fn run() -> usize { let mut v0 = 1;",
            );
            for n in 1..=calls {
                writeln!(source, "v0 = h(v0, {n});").unwrap();
            }
            source.push_str("v0 + h(v0, 0) }");
            let (procedure, snapshot) = procedure_and_snapshot(&source, "run");
            let [(reference, eager_visits), (actual, visits)] =
                compare_producer_partial_flows(&procedure, &snapshot, usize::MAX);
            assert!(matches!(
                reference.outcome,
                PartialFlowOutcome::Complete | PartialFlowOutcome::Truncated
            ));
            assert_eq!(actual, reference, "{calls} calls");
            assert!(
                visits * 4 < eager_visits,
                "{calls} calls: {visits} / {eager_visits}"
            );
            if let Some(previous) = previous_visits {
                assert!(
                    visits * 10 <= previous * 22,
                    "{calls} calls: {visits} / {previous}"
                );
            }
            previous_visits = Some(visits);
            if calls == 1300 {
                let [(stopped, _), (within_budget, _)] = compare_producer_partial_flows(
                    &procedure,
                    &snapshot,
                    (visits + eager_visits) / 2,
                );
                assert_eq!(stopped.outcome, PartialFlowOutcome::ExceededBudget);
                assert_eq!(within_budget, reference);
            }
        }
    }

    #[test]
    fn parameter_returned_reaches_the_normal_return_port() {
        let result = partial_flows(
            "pub fn identity(value: u32) -> u32 {\n    value\n}\n",
            "identity",
        );
        assert!(
            port_flows(&result).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && **to == PartialFlowPort::NormalReturn
            }),
            "a returned parameter flows to the normal return port: {result:?}"
        );
    }

    #[test]
    fn parameter_passed_to_a_call_reaches_the_argument_port() {
        let result = partial_flows(
            "pub fn forward(value: u32) {\n    sink(value);\n}\n\nfn sink(_value: u32) {}\n",
            "forward",
        );
        assert!(
            port_flows(&result).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && matches!(to, PartialFlowPort::CallArgument { ordinal: 0, .. })
            }),
            "a parameter passed to a call flows to that argument port: {result:?}"
        );
    }

    #[test]
    fn value_stored_into_self_field_reaches_a_heap_port_rooted_at_the_receiver() {
        let result = partial_flows(
            "pub struct Holder {\n    field: u32,\n}\n\nimpl Holder {\n    pub fn store(&mut self, value: u32) {\n        self.field = value;\n    }\n}\n",
            "store",
        );
        assert!(
            port_flows(&result).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && matches!(
                        to,
                        PartialFlowPort::Heap { root, selectors, tail: AccessPathTail::Exact }
                            if **root == PartialFlowPort::Receiver
                                && matches!(selectors.as_ref(), [HeapSelector::Field(_)])
                    )
            }),
            "a value stored into self.field flows to the receiver's field port: {result:?}"
        );
    }

    #[test]
    fn parameter_captured_by_a_move_closure_reaches_a_capture_out_port() {
        let result = partial_flows(
            "pub fn capture(value: u32) -> impl Fn() -> u32 {\n    move || value\n}\n",
            "capture",
        );
        assert!(
            port_flows(&result).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && matches!(to, PartialFlowPort::CaptureOut { .. })
            }),
            "a parameter captured by a move closure reaches the capture-out port: {result:?}"
        );
    }

    #[test]
    fn loaded_parameter_field_is_an_entry_seed_of_its_heap_port() {
        let result = partial_flows(
            "pub struct Holder {\n    field: u32,\n}\n\npub fn read(holder: Holder) -> u32 {\n    holder.field\n}\n",
            "read",
        );
        assert!(
            port_flows(&result).iter().any(|(from, to)| {
                matches!(from, PartialFlowPort::Heap { root, selectors, .. }
                if **root == PartialFlowPort::Parameter { ordinal: 0 }
                    && matches!(selectors.as_ref(), [HeapSelector::Field(_)]))
                    && **to == PartialFlowPort::NormalReturn
            }),
            "a loaded parameter field flows from its heap port to the return: {result:?}"
        );
    }

    #[test]
    fn field_written_then_read_kills_the_entry_value_through_a_formal() {
        let result = partial_flows(
            "pub struct Holder {\n    field: u32,\n}\n\npub fn rewrite(mut holder: Holder, value: u32) -> u32 {\n    holder.field = value;\n    holder.field\n}\n",
            "rewrite",
        );
        let flows = port_flows(&result);
        assert!(
            flows.iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 1 }
                    && **to == PartialFlowPort::NormalReturn
            }),
            "the stored value reaches the return through the load: {result:?}"
        );
        // #9651: `holder` is never rebound and its field store is a direct
        // cell, so the store overwrites the caller's value of the field and
        // the entry value no longer reaches the load.
        assert!(
            !flows.iter().any(|(from, to)| {
                matches!(from, PartialFlowPort::Heap { root, .. }
                if **root == PartialFlowPort::Parameter { ordinal: 0 })
                    && **to == PartialFlowPort::NormalReturn
            }),
            "the formal's field store kills the entry value of the field: {result:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8896: a DerefMut field store falsely killed the returned member content"
    )]
    fn deref_mut_field_store_does_not_claim_a_direct_cell_kill() {
        let source = "use core::ops::{Deref, DerefMut};\nstruct Inner { value: i32 }\nstruct Wrapper { inner: Inner }\nimpl Deref for Wrapper { type Target = Inner; fn deref(&self) -> &Inner { &self.inner } }\nimpl DerefMut for Wrapper { fn deref_mut(&mut self) -> &mut Inner { &mut self.inner } }\npub fn make(value: i32) -> Wrapper { let mut w = Wrapper { inner: Inner { value } }; w.value = 0; w }\n";
        use brokk_bifrost_analysis::analyzer::semantic::SemanticCapability;
        use brokk_bifrost_analysis::analyzer::semantic::oracle::value_flow::ValueFlowRelationKind;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::file_local_procedure_relations;

        let (procedure, _) = procedure_and_snapshot(source, "make");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let snapshot = file_local_procedure_relations(
            &procedure,
            &OracleCallContext::empty(),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("file-local relation projection")
        .available_value()
        .cloned()
        .expect("DerefMut store retains a relation snapshot");
        let deref_stores = snapshot
            .relations()
            .iter()
            .filter(|relation| {
                relation.kind == ValueFlowRelationKind::MemoryStore
                    && procedure.semantics().gaps().iter().any(|gap| {
                        gap.point == relation.point.id()
                            && gap.capability == SemanticCapability::Calls
                    })
            })
            .collect::<Vec<_>>();
        assert!(
            !deref_stores.is_empty(),
            "the DerefMut store is represented"
        );
        assert!(
            deref_stores.iter().all(|relation| !relation.strong_update),
            "a user-defined DerefMut store cannot certify a direct-cell kill: {deref_stores:#?}"
        );
    }

    #[test]
    fn unresolved_call_projection_keeps_its_flows_and_is_open() {
        // An unresolved dispatch gap makes the projection `Unknown`, with the
        // snapshot attached: the arm that writes flows with outcome 0 and open = 1.
        let result = parse_time_flows(
            "pub fn keep(value: u32) -> u32 {\n    missing_helper();\n    value\n}\n",
            "keep",
        );
        assert_eq!(result.outcome, PartialFlowOutcome::Complete, "{result:?}");
        assert!(
            result.has_undischarged_gap(),
            "an unresolved call leaves the procedure open: {result:?}"
        );
        assert_eq!(
            result.detail.as_deref(),
            Some("unknown"),
            "the head names the projection outcome that carried the snapshot: {result:?}"
        );
        assert!(
            port_flows(&result).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && **to == PartialFlowPort::NormalReturn
            }),
            "the flow past the open call is still recorded: {result:?}"
        );
    }

    #[test]
    fn comparison_guard_kills_the_value_on_its_barrier_arm() {
        let guarded = partial_flows(
            "pub fn clamp(value: i64) -> i64 {\n    if value < 10 {\n        return value;\n    }\n    0\n}\n",
            "clamp",
        );
        assert!(
            !port_flows(&guarded).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && **to == PartialFlowPort::NormalReturn
            }),
            "the guard's barrier arm removes the parameter before its return: {guarded:?}"
        );
        let unguarded = partial_flows(
            "pub fn direct(value: i64) -> i64 {\n    return value;\n}\n",
            "direct",
        );
        assert!(
            port_flows(&unguarded).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && **to == PartialFlowPort::NormalReturn
            }),
            "the same return without a guard keeps the flow: {unguarded:?}"
        );
    }

    #[test]
    fn call_result_on_a_loop_back_edge_reaches_the_next_iteration() {
        let mut source = String::from(
            "fn step(value: i32) -> i32 { value }\n\
         pub fn cycle(mut value: i32, again: bool, choose: bool) -> i32 {\n\
             while again {\n\
                 if choose {\n",
        );
        source.push_str("                    let carried = step(value);\n");
        for _ in 1..65 {
            source.push_str("                    step(carried);\n");
        }
        source.push_str(
            "                    value = step(carried);\n\
                 } else {\n\
                     value = value;\n\
                 }\n\
             }\n\
             value\n\
         }\n",
        );
        let (procedure, snapshot) = procedure_and_snapshot(&source, "cycle");
        let semantics = procedure.semantics();
        let calls = semantics.call_sites();
        assert_eq!(calls.len(), 66, "the fixture has 66 call sites");
        let first_call = &calls[0];
        let first_crossed_call = calls[1].id;
        let last_crossed_call = calls[64].id;
        let last_call = &calls[65];
        assert!(first_call.id.index() < 64 && last_crossed_call.index() >= 64);

        let complete = compute_partial_flows(&procedure, &snapshot);
        assert_eq!(
            complete.outcome,
            PartialFlowOutcome::Complete,
            "{complete:?}"
        );
        let crossed = complete
            .flows
            .iter()
            .find(|flow| {
                matches!(
                    &complete.ports[flow.from.index()],
                    PartialFlowPort::CallResult { call, ordinal: None } if *call == first_call.id
                ) && matches!(
                    &complete.ports[flow.to.index()],
                    PartialFlowPort::CallArgument { call, ordinal: 0 } if *call == last_call.id
                )
            })
            .expect("the first call result reaches the last call argument in the joined branch");
        assert!(
            crossed.crossed.iter().any(|calls| {
                !calls.contains(&first_call.id)
                    && calls.contains(&first_crossed_call)
                    && calls.contains(&last_crossed_call)
            }),
            "the forward flow crosses calls 1 through 64, but not its source call: {crossed:?}"
        );

        let last_result = input_port_seed(
            &procedure,
            &snapshot,
            &PartialFlowPort::CallResult {
                call: last_call.id,
                ordinal: None,
            },
        )
        .expect("the final call result seeds at its normal continuation");
        let first_argument = procedure
            .value_handle(first_call.arguments[0].value)
            .expect("the first call argument is a live value");
        let observation = ExtraObservation {
            point: first_call.point,
            phase: ExtraPhase::BeforeEffects,
            carrier: ValueFlowEndpoint::for_value(first_argument),
        };
        let mut fixpoint_budget = SemanticBudget::default();
        let fixpoint_cancellation = CancellationToken::new();
        let extended = compute_partial_flows_with(
            &procedure,
            &snapshot,
            &[last_result],
            &[observation],
            true,
            &mut SemanticRequest::new(&mut fixpoint_budget, &fixpoint_cancellation),
        );
        let back_edge = extended
            .flows
            .iter()
            .find(|flow| flow.seed == 0 && flow.target == ExtraTarget::Observation(0))
            .expect("the last call continuation reaches the first call argument next iteration");
        assert!(
            back_edge.crossed.iter().any(|calls| calls.is_empty()),
            "the direct loop back edge crosses no calls after its continuation seed: {back_edge:?}"
        );
        let witness = back_edge
            .witness
            .as_deref()
            .expect("witnesses were requested");
        assert!(witness.iter().any(|step| step.event == SEED_EVENT));
        assert!(witness.iter().any(|step| step.event != SEED_EVENT));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#5223: barrier filtering scanned unused live carriers at every point"
    )]
    fn barrier_filter_only_observes_propagating_carriers() {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::ObservationFilter;

        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::compute_partial_flows_filtered;

        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::observation_value;

        use brokk_bifrost_analysis::analyzer::semantic::oracle::model::ObservationPhase;

        use brokk_bifrost_analysis::analyzer::semantic::ids::ProgramPointId;

        use brokk_bifrost_analysis::analyzer::semantic::ir::model::SemanticValueKind;

        use brokk_bifrost_analysis::analyzer::semantic::ids::ValueId;

        struct Seen {
            observations: Vec<(ProgramPointId, ValueFlowEndpoint)>,
            blocked: Option<(ProgramPointId, ValueId)>,
        }
        impl ObservationFilter for Seen {
            type Error = std::convert::Infallible;

            fn permits(
                &mut self,
                point: ProgramPointId,
                _phase: ObservationPhase,
                endpoint: &ValueFlowEndpoint,
                _request: &mut SemanticRequest<'_>,
            ) -> Result<bool, Self::Error> {
                self.observations.push((point, endpoint.clone()));
                Ok(self.blocked.is_none_or(|(blocked_point, blocked_value)| {
                    point != blocked_point || observation_value(endpoint) != Some(blocked_value)
                }))
            }
        }
        let (procedure, snapshot) = procedure_and_snapshot(
            "pub fn carry(value: String) -> String { unrelated(); value }\nfn unrelated() {}\n",
            "carry",
        );
        let semantics = procedure.semantics();
        let parameter = semantics
            .values()
            .iter()
            .find(|value| matches!(value.kind, SemanticValueKind::Parameter { ordinal: 0, .. }))
            .expect("the fixture has a parameter")
            .id;
        let unrelated = semantics
            .call_sites()
            .first()
            .expect("the unrelated call")
            .point;
        let mut seen = Seen {
            observations: Vec::new(),
            blocked: None,
        };
        let mut fixpoint_budget = SemanticBudget::default();
        let fixpoint_cancellation = CancellationToken::new();
        let mut fixpoint_request =
            SemanticRequest::new(&mut fixpoint_budget, &fixpoint_cancellation);
        let result = compute_partial_flows_filtered(
            &procedure,
            &snapshot,
            &[],
            &[],
            false,
            &[],
            &mut seen,
            &mut fixpoint_request,
        )
        .unwrap();
        assert!(port_flows(&result.partial).iter().any(|(from, to)| {
            **from == PartialFlowPort::Parameter { ordinal: 0 }
                && **to == PartialFlowPort::NormalReturn
        }));
        assert!(
            seen.observations
                .iter()
                .any(|(_, endpoint)| observation_value(endpoint) == Some(parameter))
        );
        assert!(
            seen.observations.iter().all(|(point, endpoint)| {
                *point != unrelated || observation_value(endpoint) != Some(parameter)
            }),
            "an unrelated call does not propagate the parameter through a value observation: {:?}",
            seen.observations
        );

        // A real observation at that point must remove the node's facts from the
        // continuation, not merely omit this one output from the result.
        let mut blocked = Seen {
            observations: Vec::new(),
            blocked: Some((unrelated, parameter)),
        };
        let observation = ExtraObservation {
            point: unrelated,
            phase: ExtraPhase::BeforeEffects,
            carrier: ValueFlowEndpoint::for_value(procedure.value_handle(parameter).unwrap()),
        };
        let result = compute_partial_flows_filtered(
            &procedure,
            &snapshot,
            &[],
            &[observation],
            false,
            &[],
            &mut blocked,
            &mut fixpoint_request,
        )
        .unwrap();
        assert!(
            !port_flows(&result.partial).iter().any(|(from, to)| {
                **from == PartialFlowPort::Parameter { ordinal: 0 }
                    && **to == PartialFlowPort::NormalReturn
            }),
            "a refused live observation removes the carrier from its continuation"
        );
    }
    #[test]
    #[brokk_bifrost_test_macros::hardwon("#6392: partial-flow propagation had no traversal bound")]
    fn traversal_refusal_discards_builtin_and_extra_flows_and_replays_as_exhausted() {
        use brokk_bifrost_analysis::analyzer::semantic::SemanticExecutionBudget;

        let (procedure, snapshot) = procedure_and_snapshot(
            "pub fn forward(value: u32) -> u32 { sink(value); sink(value); value }\nfn sink(_value: u32) {}\n",
            "forward",
        );
        let seed = input_port_seed(
            &procedure,
            &snapshot,
            &PartialFlowPort::Parameter { ordinal: 0 },
        )
        .expect("the parameter seeds at entry");
        let cancellation = CancellationToken::new();
        let mut budget = SemanticBudget::default();
        let execution = SemanticExecutionBudget::new(usize::MAX);
        let full = compute_partial_flows_with(
            &procedure,
            &snapshot,
            std::slice::from_ref(&seed),
            &[],
            false,
            &mut SemanticRequest::with_execution_budget(&mut budget, &cancellation, &execution),
        );
        assert_eq!(full.partial.outcome, PartialFlowOutcome::Complete);
        assert!(!full.partial.flows.is_empty() && !full.flows.is_empty());
        let visits = execution.work().traversal_steps;
        assert!(visits > 1, "the real procedure propagates facts: {full:?}");

        // Refuse the last visit, after earlier call observations already exist.
        // The fork/replay path must preserve that the solve was exhausted.
        let limited = SemanticExecutionBudget::for_fixpoint(visits - 1);
        let (before, child) = limited.fork();
        let mut budget = SemanticBudget::default();
        let stopped = compute_partial_flows_with(
            &procedure,
            &snapshot,
            &[seed],
            &[],
            false,
            &mut SemanticRequest::with_execution_budget(&mut budget, &cancellation, &child),
        );
        assert_eq!(stopped.partial.outcome, PartialFlowOutcome::ExceededBudget);
        assert!(
            stopped.partial.flows.is_empty() && stopped.flows.is_empty(),
            "{stopped:?}"
        );
        assert!(stopped.partial.has_undischarged_gap() && !stopped.partial.relations_proven());
        let charge = child
            .charge_since(&before)
            .expect("the fork records its work");
        assert!(limited.replay_charge(&before, &charge));
        assert_eq!(limited.work().traversal_steps, visits - 1);
        assert!(limited.work().exhausted);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8896: extra-seed and filtered derivations closed a mixed return's member boundary"
    )]
    fn mixed_return_member_coverage_survives_recomputation_and_filtering() {
        use brokk_bifrost_analysis::analyzer::semantic::ids::ProgramPointId;
        use brokk_bifrost_analysis::analyzer::semantic::oracle::model::ObservationPhase;
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::{
            ObservationFilter, compute_partial_flows_filtered,
        };

        struct AllowAll;
        impl ObservationFilter for AllowAll {
            type Error = std::convert::Infallible;

            fn permits(
                &mut self,
                _point: ProgramPointId,
                _phase: ObservationPhase,
                _endpoint: &ValueFlowEndpoint,
                _request: &mut SemanticRequest<'_>,
            ) -> Result<bool, Self::Error> {
                Ok(true)
            }
        }

        let source = "pub struct Pair { value: u32 }\npub fn mixed(flag: bool, value: u32, original: Pair) -> Pair { if flag { return Pair { value }; } original }\n";
        let (_, parts, stored) = crate::engine_tests::rust_analyzer_store_semantic_ir_tests::rust_departing_root_tests::partial_flows_of(source);
        let index = parts
            .iter()
            .position(|part| part.locator.declaration().last_segment_name() == Some("mixed"))
            .expect("mixed procedure");
        assert!(!stored[index].relations_proven());

        let (procedure, snapshot) = procedure_and_snapshot(source, "mixed");
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let recomputed =
            compute_partial_flows_with(&procedure, &snapshot, &[], &[], false, &mut request);
        let seed = input_port_seed(
            &procedure,
            &snapshot,
            &PartialFlowPort::Parameter { ordinal: 1 },
        )
        .expect("the parameter has an entry seed");
        let mut filter = AllowAll;
        let filtered = compute_partial_flows_filtered(
            &procedure,
            &snapshot,
            &[seed],
            &[],
            false,
            &[],
            &mut filter,
            &mut request,
        )
        .unwrap();
        assert!(!recomputed.partial.relations_proven());
        assert!(!filtered.partial.relations_proven());
        // The two inline projects have distinct mount IDs in their field
        // locators. Compare the row shape and the coverage bit across them.
        assert_eq!(recomputed.partial.ports.len(), stored[index].ports.len());
        assert_eq!(recomputed.partial.flows, stored[index].flows);
    }
}
