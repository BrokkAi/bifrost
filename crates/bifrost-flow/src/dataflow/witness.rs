//! Re-export of `brokk_bifrost_flow_api::dataflow::witness`.

pub use brokk_bifrost_flow_api::dataflow::witness::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::{
        DispatchBoundaryKind, EvidenceCompleteness, IcfgEdgeKind, ProcedureIcfgEdge, ProofStatus,
    };
    use crate::dataflow::{FactId, PathQuality};
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn stable_witness_step_codec_rebinds_live_handles_and_facts() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, SemanticBudget, SemanticRequest,
        };

        let (project, workspace) =
            crate::inline_project::python_workspace(&[("witness.py", "def run():\n    pass\n")]);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("witness.py"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.locator().declaration().last_segment_name() == Some("run"))
            .unwrap();
        let handle = artifact.procedure_handle(procedure.id()).unwrap();
        let entry = handle.point_handle(procedure.entry_point()).unwrap();
        let fact = FactId::new(0);
        let step = SummaryWitnessStep::new(
            SummaryWitnessStepKind::Seed,
            entry.clone(),
            None,
            None,
            None,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
            fact,
            fact,
        );
        let row = WitnessStepRow::encode(&step, |id| Some(id.index())).unwrap();
        let rebound = row
            .rebind(
                |locator, ordinal| {
                    (entry.locator() == Some(locator) && entry.id().index() == ordinal)
                        .then(|| entry.clone())
                },
                |_| None,
                |key| FactId::try_from_index(*key).ok(),
            )
            .unwrap();
        assert_eq!(rebound.bind(rebound.input_fact, rebound.output_fact), step);
        assert_eq!(
            row.rebind(|_, _| None, |_| None, |_| Some(fact)),
            Err(WitnessStepCodecError::Source)
        );
    }

    #[test]
    #[hardwon("35242d006da3: cloned dispatch target locators escaped witness byte caps")]
    fn long_dispatch_locator_obeys_witness_byte_cap() {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CancellationToken, DeferredInvocationKind, SemanticBudget, SemanticRequest,
        };

        let long_name = format!("target_{}", "x".repeat(8_192));
        let (project, workspace) = crate::inline_project::python_workspace(&[(
            "witness.py",
            &format!(
                "def run():\n    pass\ndef short():\n    pass\ndef {long_name}():\n    pass\n"
            ),
        )]);
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("witness.py"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = |name: &str| {
            artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure.locator().declaration().last_segment_name() == Some(name)
                })
                .unwrap()
        };
        let run = procedure("run");
        let handle = artifact.procedure_handle(run.id()).unwrap();
        let entry = handle.point_handle(run.entry_point()).unwrap();
        let exit = handle.point_handle(run.normal_exit_point()).unwrap();
        let short = procedure("short").locator();
        let long = procedure(&long_name).locator();
        let fact = FactId::new(0);
        let seed_id = WitnessEvidenceId::try_from_index(0).unwrap();
        let seed = WitnessEvidenceNode::seed(entry.clone(), fact);

        for (short_boundary, long_boundary) in [
            (
                DispatchBoundaryKind::External(Some(short.clone())),
                DispatchBoundaryKind::External(Some(long.clone())),
            ),
            (
                DispatchBoundaryKind::Unmaterialized(short.clone()),
                DispatchBoundaryKind::Unmaterialized(long.clone()),
            ),
            (
                DispatchBoundaryKind::Deferred {
                    target: short.clone(),
                    kind: DeferredInvocationKind::Async,
                },
                DispatchBoundaryKind::Deferred {
                    target: long.clone(),
                    kind: DeferredInvocationKind::Async,
                },
            ),
        ] {
            let short_edge = ProcedureIcfgEdge {
                source: entry.clone(),
                target: exit.clone(),
                kind: IcfgEdgeKind::CallToNormalContinuation,
                origin: None,
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                boundary: Some(short_boundary),
            };
            let long_edge = ProcedureIcfgEdge {
                boundary: Some(long_boundary),
                ..short_edge.clone()
            };
            let short_node = WitnessEvidenceNode::edge(
                seed_id,
                PathQuality::PROVEN_COMPLETE,
                &short_edge,
                fact,
                fact,
            );
            let long_node = WitnessEvidenceNode::edge(
                seed_id,
                PathQuality::PROVEN_COMPLETE,
                &long_edge,
                fact,
                fact,
            );
            let short_total = seed.retained_bytes() + short_node.retained_bytes();
            let long_total = seed.retained_bytes() + long_node.retained_bytes();
            // The authored identifier length is an independent lower bound on the
            // cloned payload, rather than a second call to the accounting helper.
            assert!(long_total >= long_name.len());
            assert!(long_total - short_total >= long_name.len() - "short".len());

            let mut short_witness_bytes = None;
            for cap in [short_total, long_total - 1, long_total] {
                for edge in [&short_edge, &long_edge] {
                    let should_retain = edge == &short_edge || cap == long_total;
                    let mut arena =
                        WitnessArena::new(WitnessRetentionLimits::best_effort(1, 64, cap).unwrap());
                    arena.commit(seed_id, seed.clone());
                    let mut alternatives = WitnessAlternatives::default();
                    let mut staged = Vec::new();
                    let mut staged_bytes = 0;
                    let admission = arena
                        .stage_candidate(
                            &mut alternatives,
                            PathQuality::PROVEN_COMPLETE,
                            WitnessCandidateBudget::new(
                                WitnessEvidenceNode::edge_retained_bytes(edge),
                                None,
                            ),
                            |_| false,
                            || {
                                assert!(should_retain, "over-cap locator must remain unallocated");
                                WitnessEvidenceNode::edge(
                                    seed_id,
                                    PathQuality::PROVEN_COMPLETE,
                                    edge,
                                    fact,
                                    fact,
                                )
                            },
                            WitnessStaging::new(&mut staged, &mut staged_bytes),
                        )
                        .unwrap();
                    if !should_retain {
                        assert!(matches!(admission, WitnessAdmission::Exhausted(_)));
                        assert!(staged.is_empty());
                        assert_eq!(staged_bytes, 0);
                        continue;
                    }
                    let WitnessAdmission::Retained(id) = admission else {
                        panic!("within-cap control must retain its witness");
                    };
                    for (id, node) in staged {
                        arena.commit(id, node);
                    }
                    assert!(arena.retained_bytes() <= cap);
                    let (store, mapping) = arena.into_compact_store([id]);
                    if edge == &long_edge {
                        assert!(store.retained_bytes() >= long_name.len());
                    }
                    let witness = store
                        .reconstruct(
                            mapping[id.index()].unwrap(),
                            PathQuality::PROVEN_COMPLETE,
                            false,
                            WitnessReconstructionLimits::default(),
                            WitnessTarget::Reached {
                                entry_point: &entry,
                                entry_fact: fact,
                                point: &exit,
                                fact,
                            },
                        )
                        .unwrap();
                    assert_eq!(witness.steps().len(), 2);
                    assert_eq!(witness.steps()[1].boundary(), edge.boundary.as_ref());
                    if edge == &long_edge {
                        assert!(witness.retained_bytes() >= long_name.len());
                        assert!(
                            witness.retained_bytes() - short_witness_bytes.unwrap()
                                >= long_name.len() - "short".len()
                        );
                    } else {
                        short_witness_bytes = Some(witness.retained_bytes());
                    }
                }
            }
        }
    }
}
