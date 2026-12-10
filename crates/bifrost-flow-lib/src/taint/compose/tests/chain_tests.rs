//! Offline draft: install as `compose/tests/chain_tests.rs` after the
//! single-pass provider interface and FakeGraph's per-procedure inventory land.
use super::*;
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::CallSlotPhase;
use brokk_bifrost_analysis::analyzer::semantic::{
    CallContinuationKind, ClosedCallExitTransfer, ClosedCallTransferForm, ControlContinuation,
    ProcedurePortKind, ValueFlowEndpoint,
};

const STAGES: [&str; 32] = [
    "stage00", "stage01", "stage02", "stage03", "stage04", "stage05", "stage06", "stage07",
    "stage08", "stage09", "stage10", "stage11", "stage12", "stage13", "stage14", "stage15",
    "stage16", "stage17", "stage18", "stage19", "stage20", "stage21", "stage22", "stage23",
    "stage24", "stage25", "stage26", "stage27", "stage28", "stage29", "stage30", "stage31",
];

struct Stage {
    append: CallSiteId,
    pop: CallSiteId,
    next: Option<CallSiteId>,
    append_transfer: ClosedCallExitTransfer,
    pop_transfer: ClosedCallExitTransfer,
}

fn chain_fixture(n: usize) -> (Fixture, Vec<Stage>) {
    assert!((2..=STAGES.len()).contains(&n));
    let mut python = String::new();
    for (index, name) in STAGES[..n].iter().enumerate() {
        python.push_str(&format!(
            "def {name}(value):\n    copied = value\n    values = []\n    values.append(copied)\n    selected = values[0]\n    values[0] = selected\n    popped = values.pop()\n    forwarded = popped\n"
        ));
        if index + 1 < n {
            python.push_str(&format!("    return {}(forwarded)\n\n", STAGES[index + 1]));
        } else {
            python.push_str("    return forwarded\n\n");
        }
    }
    let project = InlineTestProject::with_language(Language::Python)
        .file("chain.py", python)
        .build();
    let workspace = project.workspace_analyzer(AnalyzerConfig::default());
    let cancellation = CancellationToken::default();
    let mut budget = SemanticBudget::default();
    let artifact = workspace
        .materialize_program_semantics(
            &project.file("chain.py"),
            &mut SemanticRequest::new(&mut budget, &cancellation),
        )
        .expect("chain semantics")
        .available_value()
        .cloned()
        .expect("chain artifact available");
    let oracle = workspace.semantic_oracle_provider();
    let mut procedures = HashMap::default();
    let mut inputs = Vec::new();
    let mut first_relation = HashMap::default();
    let mut stages = Vec::new();
    for (index, &name) in STAGES[..n].iter().enumerate() {
        let procedure = artifact
            .procedures()
            .iter()
            .find(|row| row.locator().declaration().last_segment_name() == Some(name))
            .and_then(|row| artifact.procedure_handle(row.id()))
            .expect("generated stage procedure");
        let mut append = None;
        let mut pop = None;
        let mut next = None;
        for call in procedure.semantics().call_sites() {
            match procedure.semantics().certified_call(call.id) {
                Some(cert) => match cert.form() {
                    ClosedCallTransferForm::StoreArgument { slot: 0 } => {
                        assert!(append.replace(call.id).is_none());
                    }
                    ClosedCallTransferForm::RemoveSlot { slot: 0, len: 1 } => {
                        assert!(pop.replace(call.id).is_none());
                    }
                    other => panic!("unexpected exact stage call: {other:?}"),
                },
                _ => {
                    assert!(next.replace(call.id).is_none(), "one inter-stage call");
                }
            }
        }
        let append = append.expect("Python producer certifies the stage append");
        let pop = pop.expect("Python producer certifies the stage pop");
        assert_eq!(next.is_some(), index + 1 < n);
        let normal = |id| {
            let call = procedure
                .semantics()
                .call_sites()
                .iter()
                .find(|call| call.id == id)
                .expect("certified call");
            assert!(
                matches!(call.normal_continuation, ControlContinuation::Target(_)),
                "certified normal continuation must be known"
            );
            brokk_bifrost_analysis::analyzer::semantic::ir::closed_call_transfer(
                procedure.semantics().certified_call(call.id),
                CallContinuationKind::Normal,
            )
            .expect("real producer transfer")
        };
        let append_transfer = normal(append);
        let pop_transfer = normal(pop);
        let pop_result = procedure
            .semantics()
            .call_sites()
            .iter()
            .find(|call| call.id == pop)
            .and_then(|call| call.result)
            .expect("pop has normal result");
        let mut relation_budget = SemanticBudget::default();
        let outcome = oracle
            .procedure_relations(
                &procedure,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut relation_budget, &cancellation),
            )
            .expect("project stage relations");
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome.available_value().expect("stage relations").clone();
        let relation = if index + 1 == n {
            snapshot.relations().iter().find(|relation| {
                matches!(&relation.source, ValueFlowEndpoint::Value(value) if value.id() == pop_result)
            })
        } else {
            snapshot.relations().iter().find(|relation| {
                matches!(&relation.source, ValueFlowEndpoint::Port(port)
                    if matches!(port.kind(), ProcedurePortKind::Parameter { ordinal: 0 }))
            })
        }
        .expect("source/late sink relation")
        .clone();
        procedures.insert(name, procedure);
        inputs.push(ValueFlowInput::new(snapshot, status));
        first_relation.insert(name, relation);
        stages.push(Stage {
            append,
            pop,
            next,
            append_transfer,
            pop_transfer,
        });
    }
    (
        Fixture {
            procedures,
            inputs,
            first_relation,
        },
        stages,
    )
}

fn stage_graph(fixture: &Fixture, stages: &[Stage], plan: &TaintAnalysisPlan) -> FakeGraph {
    let mut graph = FakeGraph::new(fixture);
    let mut inventory = HashMap::default();
    for (index, stage) in stages.iter().enumerate() {
        let procedure = &fixture.procedures[STAGES[index]];
        let append_after = PartialFlowPort::CallReceiverSlot {
            call: stage.append,
            slot: 0,
            phase: CallSlotPhase::After,
        };
        let pop_before = PartialFlowPort::CallReceiverSlot {
            call: stage.pop,
            slot: 0,
            phase: CallSlotPhase::Before,
        };
        let mut ports = vec![
            parameter(0),
            argument(stage.append, 0),
            append_after,
            pop_before,
            result(stage.pop),
        ];
        // The second edge is the local indexed read and writeback between
        // append and pop. It is deliberately not an interprocedural shortcut.
        let mut edges = vec![(0, 1), (2, 3)];
        if let Some(next) = stage.next {
            ports.push(argument(next, 0));
            edges.push((4, 5));
            let callee = &fixture.procedures[STAGES[index + 1]];
            graph.route(
                procedure,
                next,
                vec![plain_candidate(callee, next)],
                Completeness::Complete,
            );
            graph.callers.insert(
                callee.durable_key(),
                Callers {
                    calls: vec![(procedure.durable_key(), next)],
                    completeness: Completeness::Complete,
                },
            );
        } else {
            graph.interior(
                procedure,
                InteriorSeed::Port(result(stage.pop)),
                sink_in(plan, procedure),
            );
        }
        ports.push(PartialFlowPort::CallReceiverSlot {
            call: stage.append,
            slot: 0,
            phase: CallSlotPhase::Before,
        });
        ports.push(PartialFlowPort::CallReceiverSlot {
            call: stage.pop,
            slot: 0,
            phase: CallSlotPhase::After,
        });
        assert!(super::super::provider::closed_call_ports_covered(
            stage.append,
            &stage.append_transfer,
            &ports,
        ));
        assert!(super::super::provider::closed_call_ports_covered(
            stage.pop,
            &stage.pop_transfer,
            &ports,
        ));
        graph.stored(procedure, &ports, &edges);
        inventory.insert(procedure.durable_key(), vec![stage.append, stage.pop]);
        graph.closed_transfers.insert(
            (procedure.durable_key(), stage.append),
            stage.append_transfer.clone(),
        );
        graph.closed_transfers.insert(
            (procedure.durable_key(), stage.pop),
            stage.pop_transfer.clone(),
        );
    }
    let first = &fixture.procedures[STAGES[0]];
    graph.interior(
        first,
        seed_of_source(plan, first),
        FakeTarget::Port(argument(stages[0].append, 0)),
    );
    graph.frontier_candidates = Some(inventory);
    graph
}

fn run_chain(n: usize) -> usize {
    let (fixture, stages) = chain_fixture(n);
    let plan = fixture.plan(&[STAGES[0]], &[STAGES[n - 1]], None);
    let graph = stage_graph(&fixture, &stages, &plan);
    let generous = CompositionBudget {
        max_procedures: 4 * n,
        max_hops: 1024 * n,
        ..BUDGET
    };
    let oracle = compose(&plan, &graph, generous);
    eprintln!(
        "chain n={n} oracle hops={} findings={} complete={} entered={} decisions={} incomplete={:?}",
        oracle.stats.hops,
        oracle.report.findings().len(),
        oracle.report.is_complete(),
        graph.entered.borrow().len(),
        graph.frontier_decisions.borrow().len(),
        oracle.incompleteness
    );
    assert!(
        oracle.incompleteness.is_empty(),
        "oracle: {:?}",
        oracle.incompleteness
    );
    assert_single_alpha_finding(&plan, &oracle.report);
    assert!(oracle.report.is_complete());

    graph.entered.borrow_mut().clear();
    graph.frontier_decisions.borrow_mut().clear();
    let limited = CompositionBudget {
        max_procedures: 4 * n,
        max_hops: 64 * n,
        ..BUDGET
    };
    let actual = compose(&plan, &graph, limited);
    let entered = graph.entered.borrow();
    let entered_set = entered.iter().collect::<std::collections::HashSet<_>>();
    let decisions = graph.frontier_decisions.borrow();
    let unique = decisions.iter().collect::<std::collections::HashSet<_>>();
    let first_repeat = STAGES[..n].iter().position(|name| {
        let key = fixture.procedures[name].durable_key();
        entered.iter().filter(|seen| **seen == key).count() > 1
    });
    let missing = stages
        .iter()
        .enumerate()
        .filter(|(index, stage)| {
            let key = fixture.procedures[STAGES[*index]].durable_key();
            !decisions.contains(&(key.clone(), stage.append))
                || !decisions.contains(&(key, stage.pop))
        })
        .count();
    eprintln!(
        "chain n={n} limited={} final_hops={} findings={} complete={} entered={}/{} distinct={} first_repeat_stage={first_repeat:?} decisions={}/{} distinct={} missing_stages={missing} incomplete={:?}",
        limited.max_hops,
        actual.stats.hops,
        actual.report.findings().len(),
        actual.report.is_complete(),
        entered.len(),
        n,
        entered_set.len(),
        decisions.len(),
        2 * n,
        unique.len(),
        actual.incompleteness
    );
    assert!(
        actual.incompleteness.is_empty(),
        "n={n}: {:?}",
        actual.incompleteness
    );
    assert!(actual.report.is_complete());
    assert_single_alpha_finding(&plan, &actual.report);
    assert_eq!(
        actual.report, oracle.report,
        "budget must not change the finding or witness"
    );

    assert_eq!(entered.len(), n, "a stage was revisited: {entered:?}");
    assert_eq!(entered_set.len(), n, "a prefix was restarted: {entered:?}");
    assert_eq!(
        decisions.len(),
        2 * n,
        "every append/pop is reached once: {decisions:?}"
    );
    assert_eq!(
        unique.len(),
        2 * n,
        "an occurrence was selected twice: {decisions:?}"
    );
    for (index, stage) in stages.iter().enumerate() {
        let key = fixture.procedures[STAGES[index]].durable_key();
        assert!(decisions.contains(&(key.clone(), stage.append)));
        assert!(decisions.contains(&(key, stage.pop)));
    }
    assert!(actual.stats.hops <= limited.max_hops);
    actual.stats.hops
}

#[test]
fn exact_list_chain_search_has_no_prefix_restart_and_linear_hops() {
    // Keep both diagnostic runs even if the old replay algorithm fails N.
    let n = std::panic::catch_unwind(|| run_chain(16));
    let two_n = std::panic::catch_unwind(|| run_chain(32));
    assert!(
        n.is_ok() && two_n.is_ok(),
        "one or both chain sizes failed; see both diagnostics above"
    );
    let n = n.unwrap();
    let two_n = two_n.unwrap();
    assert!(
        two_n <= 3 * n,
        "doubling the linear graph must not quadruple search work: {n} -> {two_n}"
    );
}
