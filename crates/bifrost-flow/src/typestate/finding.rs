use std::hash::Hash;

use brokk_bifrost_core::cancellation::is_cancelled_at_checkpoint;

use crate::analyzer::semantic::{CancellationToken, ProgramPointHandle, SemanticLocator};
use crate::dataflow::{
    PathQuality, PathQualityFrontier, SummaryWitness, WitnessReconstructionLimits,
};
use crate::hash::{HashMap, HashSet};

use super::{
    CompiledProtocol, ProtocolAnalysisMode, ProtocolStateId, ProtocolTerminalObservationSpec,
    TypestateBindingPlan, TypestateEventBindingId, TypestateFact, TypestateFlowProblemError,
    TypestateSubjectId, TypestateSummaryResult, TypestateTerminalBindingId,
    TypestateUncertaintySet, TypestateViolation,
};
use crate::taint::compose::HopQuality;

pub use brokk_bifrost_flow_api::typestate::finding::{
    MAX_TYPESTATE_FINDING_CANDIDATES, MAX_TYPESTATE_FINDING_REACHED_ROWS,
    MAX_TYPESTATE_FINDING_WITNESS_BYTES, MAX_TYPESTATE_FINDING_WITNESS_EXPANSIONS,
    MAX_TYPESTATE_FINDINGS, MAX_TYPESTATE_WITNESS_EXPANSIONS, MAX_TYPESTATE_WITNESS_STEPS,
    MAX_TYPESTATE_WITNESSES_PER_FINDING, TypestateFinding, TypestateFindingCertainty,
    TypestateFindingEvidence, TypestateFindingKind, TypestateFindingLimits, TypestateFindingReport,
    TypestateFindingWitness, TypestateFindingWork, TypestateWitness, TypestateWitnessStep,
};

/// One retained composed path and its already projected witness.
pub struct ComposedTerminalPath {
    pub fact: TypestateFact,
    pub first_unproven: Box<[super::FirstUnprovenEvent]>,
    pub quality: HopQuality,
    pub witness: SummaryWitness,
    pub relation_sites: Box<[(super::FirstUnprovenRelationKind, SemanticLocator)]>,
}

impl ComposedTerminalPath {
    fn event_admitted(
        &self,
        subject: TypestateSubjectId,
        binding_definitive: bool,
        event: &super::FirstUnprovenEvent,
    ) -> bool {
        let certain = binding_definitive
            && self.quality.is_certain()
            && self.fact.uncertainty().is_empty()
            && !self.fact.abstained();
        match event {
            super::FirstUnprovenEvent::None => certain,
            super::FirstUnprovenEvent::Relation(relation) => relation.subject() == subject,
            super::FirstUnprovenEvent::Lost => false,
        }
    }

    pub fn admitted(&self, subject: TypestateSubjectId, binding_definitive: bool) -> bool {
        self.first_unproven
            .iter()
            .any(|event| self.event_admitted(subject, binding_definitive, event))
    }

    pub fn all_admitted(&self, subject: TypestateSubjectId, binding_definitive: bool) -> bool {
        !self.first_unproven.is_empty()
            && self
                .first_unproven
                .iter()
                .all(|event| self.event_admitted(subject, binding_definitive, event))
    }
}

/// Build a terminal finding from object-search paths without rerunning a
/// solver. Each witness is the search's retained hop derivation.
pub fn composed_terminal_finding(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    terminal_id: TypestateTerminalBindingId,
    paths: &[ComposedTerminalPath],
    analysis_complete: bool,
) -> Option<TypestateFinding> {
    let binding = bindings
        .terminal_binding(terminal_id)
        .expect("composed terminal names a compiled binding");
    let expectation = protocol
        .terminal_expectation(binding.expectation())
        .expect("terminal binding names a compiled expectation");
    let binding_definitive = binding.quality().is_definitive()
        && bindings
            .subject(binding.subject())
            .is_some_and(|subject| subject.quality().is_definitive());
    let mut actual_states = Vec::new();
    let mut uncertainty = TypestateUncertaintySet::default();
    let mut abstained = false;
    let mut failing_proven = false;
    let mut all_paths_definitive = binding_definitive && !paths.is_empty();
    let mut witnesses = Vec::new();
    let mut failing_paths = 0_usize;
    let mut relation_sites = Vec::new();
    for path in paths {
        let fact = path.fact;
        let state = fact
            .state_observation()
            .map(|(_, state, _, _)| state)
            .or_else(|| fact.terminal_observation().map(|(_, state)| state));
        let Some(state) = state else {
            continue;
        };
        let definitive = binding_definitive
            && path.quality.is_certain()
            && fact.uncertainty().is_empty()
            && !fact.abstained();
        if expectation.expected_states().binary_search(&state).is_err()
            && !path.admitted(binding.subject(), binding_definitive)
        {
            continue;
        }
        actual_states.push(state);
        uncertainty = uncertainty.union(fact.uncertainty());
        abstained |= fact.abstained();
        all_paths_definitive &= definitive;
        if expectation.expected_states().binary_search(&state).is_err() {
            failing_paths += 1;
            for (kind, site) in path.relation_sites.iter() {
                if relation_sites
                    .iter()
                    .filter(|(retained, _)| retained == kind)
                    .count()
                    < MAX_TYPESTATE_WITNESSES_PER_FINDING
                    && !relation_sites.contains(&(*kind, site.clone()))
                {
                    relation_sites.push((*kind, site.clone()));
                }
            }
            failing_proven |= definitive;
            if witnesses.len() < MAX_TYPESTATE_WITNESSES_PER_FINDING {
                witnesses.push(TypestateFindingWitness::new(
                    Some(state),
                    TypestateWitness::from_summary(
                        path.witness.clone(),
                        fact.uncertainty(),
                        fact.abstained(),
                    ),
                ));
            }
        }
    }
    actual_states.sort_unstable();
    actual_states.dedup();
    let failing = actual_states
        .iter()
        .filter(|state| expectation.expected_states().binary_search(state).is_err())
        .count();
    let certainty = terminal_finding_certainty(
        protocol.semantics().analysis_mode,
        analysis_complete,
        failing,
        actual_states.len(),
        failing_proven,
        all_paths_definitive,
    )?;
    let omitted_witnesses = failing_paths.saturating_sub(witnesses.len());
    let finding = TypestateFinding::new(
        binding.subject(),
        binding.site().identity().clone(),
        TypestateFindingKind::TerminalExpectation {
            binding: terminal_id,
            expectation: binding.expectation(),
            actual_states: actual_states.into_boxed_slice(),
        },
        certainty,
        TypestateFindingEvidence::new(
            failing_proven,
            failing_proven && all_paths_definitive,
            analysis_complete,
            uncertainty,
            abstained,
        ),
        witnesses.into_boxed_slice(),
        omitted_witnesses,
        relation_sites.into_boxed_slice(),
    );
    assert_constructed_finding_domain(bindings, &finding);
    Some(finding)
}

pub fn composed_error_finding(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    violation: TypestateViolation,
    paths: &[ComposedTerminalPath],
    analysis_complete: bool,
    has_competing_outcome: bool,
) -> Option<TypestateFinding> {
    let binding = bindings
        .event_binding(violation.event_binding())
        .expect("composed violation names a compiled event binding");
    let binding_definitive = binding.quality().is_definitive()
        && bindings
            .subject(binding.subject())
            .is_some_and(|subject| subject.quality().is_definitive());
    let mut uncertainty = TypestateUncertaintySet::default();
    let mut abstained = false;
    let mut proven = false;
    let mut proven_complete = false;
    let mut witnesses = Vec::new();
    let mut admitted_paths = 0_usize;
    let mut relation_sites = Vec::new();
    for path in paths {
        if !path.admitted(binding.subject(), binding_definitive) {
            continue;
        }
        admitted_paths += 1;
        for (kind, site) in path.relation_sites.iter() {
            if relation_sites
                .iter()
                .filter(|(retained, _)| retained == kind)
                .count()
                < MAX_TYPESTATE_WITNESSES_PER_FINDING
                && !relation_sites.contains(&(*kind, site.clone()))
            {
                relation_sites.push((*kind, site.clone()));
            }
        }
        uncertainty = uncertainty.union(path.fact.uncertainty());
        abstained |= path.fact.abstained();
        let definitive =
            binding_definitive && path.fact.uncertainty().is_empty() && !path.fact.abstained();
        proven |= definitive && path.quality.proven;
        proven_complete |= definitive && path.quality.is_certain();
        if witnesses.len() < MAX_TYPESTATE_WITNESSES_PER_FINDING {
            witnesses.push(TypestateFindingWitness::new(
                None,
                TypestateWitness::from_summary(
                    path.witness.clone(),
                    path.fact.uncertainty(),
                    path.fact.abstained(),
                ),
            ));
        }
    }
    if admitted_paths == 0 {
        return None;
    }
    let aggregate = ViolationAggregate {
        uncertainty,
        abstained,
        has_definite_proven_path: proven,
        has_definite_proven_complete_path: proven_complete,
    };
    let finding = TypestateFinding::new(
        binding.subject(),
        binding.site().identity().clone(),
        TypestateFindingKind::ErrorTransition {
            binding: binding.id(),
            event: binding.event(),
            from: violation.from(),
            to: violation.to(),
        },
        error_transition_certainty(
            protocol.semantics().analysis_mode,
            analysis_complete,
            &aggregate,
            has_competing_outcome,
        ),
        TypestateFindingEvidence::new(
            proven,
            proven_complete,
            analysis_complete,
            uncertainty,
            abstained,
        ),
        witnesses.into_boxed_slice(),
        admitted_paths.saturating_sub(MAX_TYPESTATE_WITNESSES_PER_FINDING),
        relation_sites.into_boxed_slice(),
    );
    assert_constructed_finding_domain(bindings, &finding);
    Some(finding)
}

// Observe actual constructed outputs, independently of report admission and
// persisted-product checks. The explicit corpus-auditing switch keeps the full
// binding census out of ordinary debug/test finding construction. It retains
// no state between requests and does not change the report.
fn assert_constructed_finding_domain(bindings: &TypestateBindingPlan, finding: &TypestateFinding) {
    #[cfg(any(test, debug_assertions))]
    {
        if std::env::var_os("BIFROST_TYPESTATE_DOMAIN_OBSERVATIONS").is_none() {
            return;
        }
        let domain = bindings
            .finding_primary_sites()
            .filter(|(subject, _)| *subject == finding.subject())
            .map(|(_, site)| site)
            .collect::<HashSet<_>>();
        assert!(
            domain.contains(finding.site()),
            "constructed finding escaped its full compiled subject domain: {finding:?}"
        );
        eprintln!("typestate_domain constructed=1 sites={}", domain.len());
    }
    #[cfg(not(any(test, debug_assertions)))]
    let _ = (bindings, finding);
}

pub fn collect_summary_findings(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    typestate_result: &TypestateSummaryResult,
) -> Result<TypestateFindingReport, TypestateFlowProblemError> {
    collect_summary_findings_with_limits(
        protocol,
        bindings,
        typestate_result,
        TypestateFindingLimits::default(),
        &CancellationToken::default(),
    )
}

pub fn collect_summary_findings_with_limits(
    protocol: &CompiledProtocol,
    bindings: &TypestateBindingPlan,
    typestate_result: &TypestateSummaryResult,
    limits: TypestateFindingLimits,
    cancellation: &CancellationToken,
) -> Result<TypestateFindingReport, TypestateFlowProblemError> {
    if bindings.protocol_hash() != protocol.hash() {
        return Err(TypestateFlowProblemError::ProtocolMismatch);
    }
    if typestate_result.protocol_hash() != protocol.hash()
        || typestate_result.binding_plan_hash() != bindings.hash()
    {
        return Err(TypestateFlowProblemError::BindingPlanMismatch);
    }

    let result = typestate_result.result();
    if result.reached().len() > limits.max_reached_rows() {
        return Err(TypestateFlowProblemError::FindingBudgetExceeded);
    }
    let mut violations = HashMap::<ViolationKey, ViolationAggregate>::default();
    let mut non_violations = HashSet::<EventOutcomeKey>::default();
    let mut violation_outcome_counts = HashMap::<EventOutcomeKey, usize>::default();
    let mut violation_witnesses = HashMap::<ViolationKey, FindingWitnessTargets>::default();
    let mut terminal_witnesses = HashMap::<TerminalWitnessKey, FindingWitnessTargets>::default();
    let mut state_witnesses = HashMap::<StateWitnessKey, FindingWitnessTargets>::default();
    let mut event_terminals: Vec<Option<ObservationAggregate>> =
        vec![None; bindings.terminal_bindings().len()];
    let mut needed_states = HashSet::<StateKey>::default();
    let mut retained_candidates = 0usize;
    // Callee seeds can propagate state back to this root. Collect every
    // terminal binding; only actual state rows establish a required join.
    for binding in bindings.terminal_bindings() {
        let terminal = protocol
            .terminal_expectation(binding.expectation())
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        if matches!(
            terminal.on(),
            ProtocolTerminalObservationSpec::AnalysisRootExit { .. }
        ) {
            let point = binding
                .site()
                .program_point_handle()
                .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
            needed_states.insert(StateKey {
                point: point.clone(),
                subject: binding.subject(),
            });
        }
    }

    for (index, reached) in result.reached().iter().enumerate() {
        check_cancellation(cancellation, index)?;
        let fact = *result
            .fact(reached.fact())
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        if let Some(violation) = fact.violation() {
            let subject = fact
                .subject()
                .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
            if bindings.event_binding(violation.event_binding()).is_none() {
                return Err(TypestateFlowProblemError::InvalidFactIdentity);
            }
            let key = ViolationKey {
                point: reached.point().clone(),
                subject,
                binding: violation.event_binding(),
                from: violation.from(),
                to: violation.to(),
            };
            retain_preferred_witness_target(
                &mut violation_witnesses,
                key.clone(),
                FindingWitnessTarget::new(
                    index,
                    reached.path_qualities(),
                    fact.uncertainty(),
                    fact.abstained(),
                )?,
            );
            if let Some(aggregate) = violations.get_mut(&key) {
                aggregate.merge(
                    reached.path_qualities(),
                    fact.uncertainty(),
                    fact.abstained(),
                );
            } else {
                charge_candidate(&mut retained_candidates, limits.max_candidates())?;
                let event_key = EventOutcomeKey {
                    point: key.point.clone(),
                    subject,
                    binding: violation.event_binding(),
                };
                violation_outcome_counts
                    .entry(event_key)
                    .and_modify(|count| *count = count.saturating_add(1))
                    .or_insert(1);
                violations.insert(
                    key,
                    ViolationAggregate::new(
                        reached.path_qualities(),
                        fact.uncertainty(),
                        fact.abstained(),
                    ),
                );
                needed_states.insert(StateKey {
                    point: reached.point().clone(),
                    subject,
                });
            }
        }
        if let Some(binding) = fact.non_violation_binding() {
            let subject = fact
                .subject()
                .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
            if bindings.event_binding(binding).is_none() {
                return Err(TypestateFlowProblemError::InvalidFactIdentity);
            }
            let key = EventOutcomeKey {
                point: reached.point().clone(),
                subject,
                binding,
            };
            if !non_violations.contains(&key) {
                charge_candidate(&mut retained_candidates, limits.max_candidates())?;
                non_violations.insert(key);
            }
        }
        if let Some((terminal_binding, state)) = fact.terminal_observation() {
            retain_preferred_witness_target(
                &mut terminal_witnesses,
                TerminalWitnessKey {
                    binding: terminal_binding,
                    state,
                },
                FindingWitnessTarget::new(
                    index,
                    reached.path_qualities(),
                    fact.uncertainty(),
                    fact.abstained(),
                )?,
            );
            let aggregate = event_terminals
                .get_mut(terminal_binding.index())
                .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
            let is_new = aggregate
                .as_ref()
                .is_none_or(|aggregate| !aggregate.contains(state));
            if is_new {
                charge_candidate(&mut retained_candidates, limits.max_candidates())?;
            }
            let aggregate = aggregate.get_or_insert_with(ObservationAggregate::default);
            aggregate.insert(
                state,
                reached.path_qualities(),
                fact.uncertainty(),
                fact.abstained(),
            );
        }
    }

    let needed_state_identities = needed_states
        .iter()
        .map(|key| (key.point.durable_key(), key.subject))
        .collect::<HashSet<_>>();
    let mut durable_reached_states = HashSet::default();
    let mut reached_states = HashMap::<StateKey, ObservationAggregate>::default();
    for (index, reached) in result.reached().iter().enumerate() {
        check_cancellation(cancellation, index)?;
        let fact = *result
            .fact(reached.fact())
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        let Some((subject, state, uncertainty, abstained)) = fact.state_observation() else {
            continue;
        };
        // Only a state row for this subject establishes an expected join.
        // Zero/control reachability alone does not mean the subject is active.
        // Durable identity diagnoses a stale join; it never remaps handles.
        let identity = (reached.point().durable_key(), subject);
        if needed_state_identities.contains(&identity) {
            durable_reached_states.insert(identity);
        }
        let key = StateKey {
            point: reached.point().clone(),
            subject,
        };
        if needed_states.contains(&key) {
            retain_preferred_witness_target(
                &mut state_witnesses,
                StateWitnessKey {
                    point: reached.point().clone(),
                    subject,
                    state,
                },
                FindingWitnessTarget::new(index, reached.path_qualities(), uncertainty, abstained)?,
            );
            let is_new = reached_states
                .get(&key)
                .is_none_or(|aggregate| !aggregate.contains(state));
            if is_new {
                charge_candidate(&mut retained_candidates, limits.max_candidates())?;
            }
            reached_states.entry(key).or_default().insert(
                state,
                reached.path_qualities(),
                uncertainty,
                abstained,
            );
        }
    }

    // A subject may never reach an exit that control flow reaches. Require a
    // live observation only when this solve actually has a state row for the
    // same subject at that durable point, but the allocation-sensitive join
    // loses it. Absence of any such state is not evidence of a stale join.
    let analysis_complete = typestate_result.is_complete()
        && needed_states.iter().all(|key| {
            !durable_reached_states.contains(&(key.point.durable_key(), key.subject))
                || reached_states.contains_key(key)
        });

    let mut findings = Vec::with_capacity(
        violations
            .len()
            .saturating_add(bindings.terminal_bindings().len()),
    );
    for (index, (key, aggregate)) in violations.into_iter().enumerate() {
        check_cancellation(cancellation, index)?;
        let binding = bindings
            .event_binding(key.binding)
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        let event_key = EventOutcomeKey {
            point: key.point.clone(),
            subject: key.subject,
            binding: key.binding,
        };
        let has_competing_outcome = non_violations.contains(&event_key)
            || violation_outcome_counts.get(&event_key).copied() != Some(1);
        let certainty = error_transition_certainty(
            protocol.semantics().analysis_mode,
            analysis_complete,
            &aggregate,
            has_competing_outcome,
        );
        let witness_target = violation_witnesses
            .get(&key)
            .copied()
            .and_then(FindingWitnessTargets::preferred)
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        findings.push(PendingTypestateFinding {
            subject: key.subject,
            site: binding.site().identity().clone(),
            kind: TypestateFindingKind::ErrorTransition {
                binding: binding.id(),
                event: binding.event(),
                from: key.from,
                to: key.to,
            },
            certainty,
            evidence: finding_evidence(&aggregate, analysis_complete),
            witness_targets: vec![PendingFindingWitness {
                observed_state: None,
                target: witness_target,
            }],
            omitted_witnesses: 0,
        });
    }

    for (index, binding) in bindings.terminal_bindings().iter().enumerate() {
        check_cancellation(cancellation, index)?;
        let terminal = protocol
            .terminal_expectation(binding.expectation())
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        let (observations, root_point) = match terminal.on() {
            ProtocolTerminalObservationSpec::AnalysisRootExit { .. } => {
                let point = binding
                    .site()
                    .program_point_handle()
                    .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
                (
                    reached_states.get(&StateKey {
                        point: point.clone(),
                        subject: binding.subject(),
                    }),
                    Some(point.clone()),
                )
            }
            ProtocolTerminalObservationSpec::Event { .. } => (
                event_terminals
                    .get(binding.id().index())
                    .and_then(Option::as_ref),
                None,
            ),
        };
        let Some(observations) = observations else {
            continue;
        };

        let mut actual_states = observations.states.keys().copied().collect::<Vec<_>>();
        actual_states.sort_unstable();
        let failing = actual_states
            .iter()
            .filter(|state| terminal.expected_states().binary_search(state).is_err())
            .count();
        let binding_definitive = binding.quality().is_definitive()
            && bindings
                .subject(binding.subject())
                .is_some_and(|subject| subject.quality().is_definitive());
        let failing_proven = observations.states.iter().any(|(state, observation)| {
            terminal.expected_states().binary_search(state).is_err()
                && observation.has_definite_proven_path
                && binding_definitive
        });
        let all_paths_definitive = binding_definitive
            && observations.states.values().all(|observation| {
                observation.has_definite_proven_complete_path
                    && observation.uncertainty.is_empty()
                    && !observation.abstained
            });
        let certainty = terminal_finding_certainty(
            protocol.semantics().analysis_mode,
            analysis_complete,
            failing,
            actual_states.len(),
            failing_proven,
            all_paths_definitive,
        );
        let Some(certainty) = certainty else {
            continue;
        };
        let evidence = terminal_finding_evidence(
            terminal.expected_states(),
            observations,
            analysis_complete,
            binding_definitive,
        );
        let targets_for_state = |state: ProtocolStateId| match root_point.as_ref() {
            Some(point) => state_witnesses
                .get(&StateWitnessKey {
                    point: (*point).clone(),
                    subject: binding.subject(),
                    state,
                })
                .copied(),
            None => terminal_witnesses
                .get(&TerminalWitnessKey {
                    binding: binding.id(),
                    state,
                })
                .copied(),
        };
        let mut omitted_witnesses = 0usize;
        let mut witness_targets =
            Vec::with_capacity(actual_states.len().min(MAX_TYPESTATE_WITNESSES_PER_FINDING));
        match certainty {
            TypestateFindingCertainty::May => {
                let mut preferred = None;
                for (state_index, state) in actual_states.iter().copied().enumerate() {
                    check_cancellation(cancellation, state_index)?;
                    if terminal.expected_states().binary_search(&state).is_ok() {
                        continue;
                    }
                    let Some(target) =
                        targets_for_state(state).and_then(FindingWitnessTargets::may_witness)
                    else {
                        continue;
                    };
                    let candidate = PendingFindingWitness {
                        observed_state: Some(state),
                        target,
                    };
                    if preferred
                        .as_ref()
                        .is_none_or(|retained: &PendingFindingWitness| {
                            candidate.target.preference() > retained.target.preference()
                        })
                    {
                        preferred = Some(candidate);
                    }
                }
                witness_targets.extend(preferred);
            }
            TypestateFindingCertainty::Must => {
                for (state_index, state) in actual_states.iter().copied().enumerate() {
                    check_cancellation(cancellation, state_index)?;
                    let Some(target) =
                        targets_for_state(state).and_then(|targets| targets.definitive)
                    else {
                        continue;
                    };
                    if witness_targets.len() < MAX_TYPESTATE_WITNESSES_PER_FINDING {
                        witness_targets.push(PendingFindingWitness {
                            observed_state: Some(state),
                            target,
                        });
                    } else {
                        omitted_witnesses = omitted_witnesses.saturating_add(1);
                    }
                }
            }
            TypestateFindingCertainty::Inconclusive => {
                debug_assert!(
                    failing > 0,
                    "terminal_finding_certainty rejects zero failures"
                );
                for (state_index, state) in actual_states.iter().copied().enumerate() {
                    check_cancellation(cancellation, state_index)?;
                    if terminal.expected_states().binary_search(&state).is_ok() {
                        continue;
                    }
                    let Some(targets) = targets_for_state(state) else {
                        continue;
                    };
                    let Some(observation) = observations.states.get(&state) else {
                        continue;
                    };
                    let target = if !observation.uncertainty.is_empty() || observation.abstained {
                        targets
                            .uncertainty_witness()
                            .or_else(|| targets.preferred())
                    } else {
                        targets.preferred()
                    };
                    let Some(target) = target else {
                        continue;
                    };
                    if witness_targets.len() < MAX_TYPESTATE_WITNESSES_PER_FINDING {
                        witness_targets.push(PendingFindingWitness {
                            observed_state: Some(state),
                            target,
                        });
                    } else {
                        omitted_witnesses = omitted_witnesses.saturating_add(1);
                    }
                }
            }
        }
        if witness_targets.is_empty() && certainty != TypestateFindingCertainty::Inconclusive {
            return Err(TypestateFlowProblemError::InvalidFactIdentity);
        }
        findings.push(PendingTypestateFinding {
            subject: binding.subject(),
            site: binding.site().identity().clone(),
            kind: TypestateFindingKind::TerminalExpectation {
                binding: binding.id(),
                expectation: binding.expectation(),
                actual_states: actual_states.into_boxed_slice(),
            },
            certainty,
            evidence,
            witness_targets,
            omitted_witnesses,
        });
    }

    check_cancelled(cancellation)?;
    findings.sort_by(compare_pending_findings);
    check_cancelled(cancellation)?;
    findings = merge_pending_findings(findings, cancellation)?;
    let omitted = findings.len().saturating_sub(MAX_TYPESTATE_FINDINGS);
    findings.truncate(MAX_TYPESTATE_FINDINGS);
    let (findings, witness_expansions, witness_bytes) =
        materialize_findings(findings, bindings, result, limits, cancellation)?;
    Ok(TypestateFindingReport::new(
        findings.into_boxed_slice(),
        omitted,
        analysis_complete,
        TypestateFindingWork::new(
            result.reached().len(),
            retained_candidates,
            witness_expansions,
            witness_bytes,
        ),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StateKey {
    point: ProgramPointHandle,
    subject: TypestateSubjectId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ViolationKey {
    point: ProgramPointHandle,
    subject: TypestateSubjectId,
    binding: TypestateEventBindingId,
    from: ProtocolStateId,
    to: ProtocolStateId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EventOutcomeKey {
    point: ProgramPointHandle,
    subject: TypestateSubjectId,
    binding: TypestateEventBindingId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TerminalWitnessKey {
    binding: TypestateTerminalBindingId,
    state: ProtocolStateId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StateWitnessKey {
    point: ProgramPointHandle,
    subject: TypestateSubjectId,
    state: ProtocolStateId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FindingWitnessTarget {
    reached_index: usize,
    quality: PathQuality,
    uncertainty: TypestateUncertaintySet,
    abstained: bool,
}

impl FindingWitnessTarget {
    fn new(
        reached_index: usize,
        paths: PathQualityFrontier,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Result<Self, TypestateFlowProblemError> {
        let quality = paths
            .iter()
            .max_by_key(|quality| (quality.is_proven(), quality.is_complete()))
            .ok_or(TypestateFlowProblemError::InvalidFactIdentity)?;
        Ok(Self {
            reached_index,
            quality,
            uncertainty,
            abstained,
        })
    }

    const fn is_definitive(self) -> bool {
        self.quality.is_proven()
            && self.quality.is_complete()
            && self.uncertainty.is_empty()
            && !self.abstained
    }

    const fn supports_may(self) -> bool {
        self.quality.is_proven() && self.uncertainty.is_empty() && !self.abstained
    }

    const fn preference(self) -> (bool, bool, std::cmp::Reverse<usize>) {
        (
            self.quality.is_proven(),
            self.quality.is_complete(),
            std::cmp::Reverse(self.reached_index),
        )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct FindingWitnessTargets {
    definitive: Option<FindingWitnessTarget>,
    may: Option<FindingWitnessTarget>,
    uncertain: Option<FindingWitnessTarget>,
}

impl FindingWitnessTargets {
    fn insert(&mut self, candidate: FindingWitnessTarget) {
        let retained = if candidate.is_definitive() {
            &mut self.definitive
        } else {
            &mut self.uncertain
        };
        if retained.is_none_or(|retained| candidate.preference() > retained.preference()) {
            *retained = Some(candidate);
        }
        if candidate.supports_may()
            && self
                .may
                .is_none_or(|retained| candidate.preference() > retained.preference())
        {
            self.may = Some(candidate);
        }
    }

    const fn preferred(self) -> Option<FindingWitnessTarget> {
        match self.definitive {
            Some(target) => Some(target),
            None => match self.may {
                Some(target) => Some(target),
                None => self.uncertain,
            },
        }
    }

    const fn may_witness(self) -> Option<FindingWitnessTarget> {
        self.may
    }

    const fn uncertainty_witness(self) -> Option<FindingWitnessTarget> {
        self.uncertain
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingFindingWitness {
    observed_state: Option<ProtocolStateId>,
    target: FindingWitnessTarget,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingTypestateFinding {
    subject: TypestateSubjectId,
    site: SemanticLocator,
    kind: TypestateFindingKind,
    certainty: TypestateFindingCertainty,
    evidence: TypestateFindingEvidence,
    witness_targets: Vec<PendingFindingWitness>,
    omitted_witnesses: usize,
}

fn retain_preferred_witness_target<Key>(
    targets: &mut HashMap<Key, FindingWitnessTargets>,
    key: Key,
    candidate: FindingWitnessTarget,
) where
    Key: Eq + Hash,
{
    targets.entry(key).or_default().insert(candidate);
}

#[derive(Debug, Clone, Copy)]
struct PathEvidenceAggregate {
    uncertainty: TypestateUncertaintySet,
    abstained: bool,
    has_definite_proven_path: bool,
    has_definite_proven_complete_path: bool,
}

impl PathEvidenceAggregate {
    fn new(
        paths: PathQualityFrontier,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) -> Self {
        let definitive = uncertainty.is_empty() && !abstained;
        Self {
            uncertainty,
            abstained,
            has_definite_proven_path: definitive && paths.has_proven_path(),
            has_definite_proven_complete_path: definitive && paths.has_proven_complete_path(),
        }
    }

    fn merge(
        &mut self,
        paths: PathQualityFrontier,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) {
        let definitive = uncertainty.is_empty() && !abstained;
        self.has_definite_proven_path |= definitive && paths.has_proven_path();
        self.has_definite_proven_complete_path |= definitive && paths.has_proven_complete_path();
        self.uncertainty = self.uncertainty.union(uncertainty);
        self.abstained |= abstained;
    }
}

type ViolationAggregate = PathEvidenceAggregate;

fn error_transition_certainty(
    mode: ProtocolAnalysisMode,
    analysis_complete: bool,
    aggregate: &ViolationAggregate,
    has_competing_outcome: bool,
) -> TypestateFindingCertainty {
    match mode {
        ProtocolAnalysisMode::May if aggregate.has_definite_proven_path => {
            TypestateFindingCertainty::May
        }
        ProtocolAnalysisMode::Must
            if analysis_complete
                && aggregate.has_definite_proven_complete_path
                && !has_competing_outcome =>
        {
            TypestateFindingCertainty::Must
        }
        ProtocolAnalysisMode::May | ProtocolAnalysisMode::Must => {
            TypestateFindingCertainty::Inconclusive
        }
    }
}

fn terminal_finding_certainty(
    mode: ProtocolAnalysisMode,
    analysis_complete: bool,
    failing: usize,
    actual_state_count: usize,
    failing_proven: bool,
    all_paths_definitive: bool,
) -> Option<TypestateFindingCertainty> {
    // A terminal-expectation finding must identify an observed state that
    // violates the expectation. Incomplete coverage belongs to the report
    // completion state, so accepting-only observations do not become a
    // spurious inconclusive finding.
    if failing == 0 {
        return None;
    }
    match mode {
        ProtocolAnalysisMode::May if failing_proven => Some(TypestateFindingCertainty::May),
        ProtocolAnalysisMode::May => Some(TypestateFindingCertainty::Inconclusive),
        ProtocolAnalysisMode::Must
            if failing == actual_state_count && analysis_complete && all_paths_definitive =>
        {
            Some(TypestateFindingCertainty::Must)
        }
        ProtocolAnalysisMode::Must => Some(TypestateFindingCertainty::Inconclusive),
    }
}

#[derive(Debug, Default, Clone)]
struct ObservationAggregate {
    states: HashMap<ProtocolStateId, ObservationEvidence>,
}

impl ObservationAggregate {
    fn contains(&self, state: ProtocolStateId) -> bool {
        self.states.contains_key(&state)
    }

    fn insert(
        &mut self,
        state: ProtocolStateId,
        paths: PathQualityFrontier,
        uncertainty: TypestateUncertaintySet,
        abstained: bool,
    ) {
        self.states
            .entry(state)
            .and_modify(|observation| observation.merge(paths, uncertainty, abstained))
            .or_insert_with(|| ObservationEvidence::new(paths, uncertainty, abstained));
    }
}

type ObservationEvidence = PathEvidenceAggregate;

fn check_cancellation(
    cancellation: &CancellationToken,
    index: usize,
) -> Result<(), TypestateFlowProblemError> {
    if is_cancelled_at_checkpoint(Some(cancellation), index) {
        Err(TypestateFlowProblemError::FindingCancelled)
    } else {
        Ok(())
    }
}

fn check_cancelled(cancellation: &CancellationToken) -> Result<(), TypestateFlowProblemError> {
    if cancellation.is_cancelled() {
        Err(TypestateFlowProblemError::FindingCancelled)
    } else {
        Ok(())
    }
}

fn charge_candidate(retained: &mut usize, maximum: usize) -> Result<(), TypestateFlowProblemError> {
    if *retained >= maximum {
        return Err(TypestateFlowProblemError::FindingBudgetExceeded);
    }
    *retained += 1;
    Ok(())
}

fn finding_evidence(
    aggregate: &PathEvidenceAggregate,
    analysis_complete: bool,
) -> TypestateFindingEvidence {
    TypestateFindingEvidence::new(
        aggregate.has_definite_proven_path,
        aggregate.has_definite_proven_complete_path,
        analysis_complete,
        aggregate.uncertainty,
        aggregate.abstained,
    )
}

fn terminal_finding_evidence(
    expected_states: &[ProtocolStateId],
    observations: &ObservationAggregate,
    analysis_complete: bool,
    binding_definitive: bool,
) -> TypestateFindingEvidence {
    let mut path_proven = false;
    let mut path_proven_complete = false;
    let mut uncertainty = TypestateUncertaintySet::default();
    let mut abstained = !binding_definitive;
    let mut saw_failing_state = false;
    for (state, observation) in &observations.states {
        if expected_states.binary_search(state).is_ok() {
            continue;
        }
        saw_failing_state = true;
        path_proven |= binding_definitive && observation.has_definite_proven_path;
        path_proven_complete |= binding_definitive && observation.has_definite_proven_complete_path;
        uncertainty = uncertainty.union(observation.uncertainty);
        abstained |= observation.abstained;
    }
    debug_assert!(saw_failing_state);
    TypestateFindingEvidence::new(
        path_proven,
        path_proven_complete,
        analysis_complete,
        uncertainty,
        abstained,
    )
}

fn compare_pending_findings(
    left: &PendingTypestateFinding,
    right: &PendingTypestateFinding,
) -> std::cmp::Ordering {
    left.site
        .cmp(&right.site)
        .then_with(|| left.subject.cmp(&right.subject))
        .then_with(|| left.kind.cmp(&right.kind))
}

fn merge_pending_findings(
    findings: Vec<PendingTypestateFinding>,
    cancellation: &CancellationToken,
) -> Result<Vec<PendingTypestateFinding>, TypestateFlowProblemError> {
    let mut merged: Vec<PendingTypestateFinding> = Vec::with_capacity(findings.len());
    for (index, finding) in findings.into_iter().enumerate() {
        check_cancellation(cancellation, index)?;
        if let Some(previous) = merged.last_mut()
            && previous.site == finding.site
            && previous.subject == finding.subject
            && previous.kind == finding.kind
        {
            previous.evidence.merge(finding.evidence);
            previous.certainty = merge_finding_certainty(previous.certainty, finding.certainty);
            previous.omitted_witnesses = previous
                .omitted_witnesses
                .saturating_add(finding.omitted_witnesses);
            for candidate in finding.witness_targets {
                if let Some(retained) = previous
                    .witness_targets
                    .iter_mut()
                    .find(|retained| retained.observed_state == candidate.observed_state)
                {
                    if should_replace_merged_witness(
                        retained.target,
                        candidate.target,
                        previous.certainty,
                    ) {
                        *retained = candidate;
                    }
                } else if previous.witness_targets.len() < MAX_TYPESTATE_WITNESSES_PER_FINDING {
                    previous.witness_targets.push(candidate);
                } else {
                    previous.omitted_witnesses = previous.omitted_witnesses.saturating_add(1);
                }
            }
            previous
                .witness_targets
                .sort_by_key(|witness| witness.observed_state);
        } else {
            merged.push(finding);
        }
    }
    Ok(merged)
}

fn should_replace_merged_witness(
    retained: FindingWitnessTarget,
    candidate: FindingWitnessTarget,
    certainty: TypestateFindingCertainty,
) -> bool {
    let (retained_supports_certainty, candidate_supports_certainty) = match certainty {
        TypestateFindingCertainty::May => (retained.supports_may(), candidate.supports_may()),
        TypestateFindingCertainty::Must => (retained.is_definitive(), candidate.is_definitive()),
        TypestateFindingCertainty::Inconclusive => {
            (!retained.is_definitive(), !candidate.is_definitive())
        }
    };
    if retained_supports_certainty != candidate_supports_certainty {
        return candidate_supports_certainty;
    }
    candidate.preference() > retained.preference()
}

const fn merge_finding_certainty(
    retained: TypestateFindingCertainty,
    candidate: TypestateFindingCertainty,
) -> TypestateFindingCertainty {
    match (retained, candidate) {
        (TypestateFindingCertainty::May, _) | (_, TypestateFindingCertainty::May) => {
            TypestateFindingCertainty::May
        }
        (TypestateFindingCertainty::Must, TypestateFindingCertainty::Must) => {
            TypestateFindingCertainty::Must
        }
        _ => TypestateFindingCertainty::Inconclusive,
    }
}

fn materialize_findings(
    findings: Vec<PendingTypestateFinding>,
    bindings: &TypestateBindingPlan,
    result: &crate::dataflow::SummaryDataflowResult<TypestateFact>,
    limits: TypestateFindingLimits,
    cancellation: &CancellationToken,
) -> Result<(Vec<TypestateFinding>, usize, usize), TypestateFlowProblemError> {
    let mut retained_expansions = 0usize;
    let mut retained_bytes = 0usize;
    let mut materialized = Vec::with_capacity(findings.len());
    for (finding_index, finding) in findings.into_iter().enumerate() {
        check_cancellation(cancellation, finding_index)?;
        let mut witnesses = Vec::with_capacity(finding.witness_targets.len());
        for (witness_index, pending) in finding.witness_targets.into_iter().enumerate() {
            check_cancellation(cancellation, witness_index)?;
            let remaining_expansions = limits
                .max_witness_expansions()
                .saturating_sub(retained_expansions);
            if remaining_expansions == 0 {
                return Err(TypestateFlowProblemError::FindingBudgetExceeded);
            }
            let reconstruction_limits = WitnessReconstructionLimits::new(
                limits.witness_reconstruction().max_steps(),
                limits
                    .witness_reconstruction()
                    .max_expansions()
                    .min(remaining_expansions),
            )
            .expect("validated typestate witness limits are positive");
            let summary = result
                .witness_for_reached_index(
                    pending.target.reached_index,
                    pending.target.quality,
                    0,
                    reconstruction_limits,
                )
                .map_err(TypestateFlowProblemError::WitnessReconstruction)?;
            let next_expansions = retained_expansions
                .checked_add(summary.work().evidence_expansions())
                .filter(|total| *total <= limits.max_witness_expansions())
                .ok_or(TypestateFlowProblemError::FindingBudgetExceeded)?;
            let next_bytes = retained_bytes
                .checked_add(summary.retained_bytes())
                .filter(|total| *total <= limits.max_witness_bytes())
                .ok_or(TypestateFlowProblemError::FindingBudgetExceeded)?;
            check_cancelled(cancellation)?;
            retained_expansions = next_expansions;
            retained_bytes = next_bytes;
            witnesses.push(TypestateFindingWitness::new(
                pending.observed_state,
                TypestateWitness::from_summary(
                    summary,
                    pending.target.uncertainty,
                    pending.target.abstained,
                ),
            ));
        }
        let finding = TypestateFinding::new(
            finding.subject,
            finding.site,
            finding.kind,
            finding.certainty,
            finding.evidence,
            witnesses.into_boxed_slice(),
            finding.omitted_witnesses,
            Box::new([]),
        );
        assert_constructed_finding_domain(bindings, &finding);
        materialized.push(finding);
    }
    Ok((materialized, retained_expansions, retained_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataflow::{PathQuality, PathQualityFrontier};
    use crate::typestate::TypestateUncertainty;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "43a2c41d9d02: May evidence can be complete from one exact local path despite unrelated global incompleteness, unlike Must and Inconclusive proof."
    )]
    fn may_finding_proof_can_be_complete_when_global_discovery_is_not() {
        let locally_complete = TypestateFindingEvidence::new(
            true,
            true,
            false,
            TypestateUncertaintySet::default(),
            false,
        );

        assert!(locally_complete.proof_complete_for(TypestateFindingCertainty::May));
        assert!(!locally_complete.proof_complete_for(TypestateFindingCertainty::Must));
        assert!(!locally_complete.proof_complete_for(TypestateFindingCertainty::Inconclusive));

        let globally_closed = TypestateFindingEvidence::new(
            true,
            false,
            true,
            TypestateUncertaintySet::default(),
            false,
        );
        assert!(globally_closed.proof_complete_for(TypestateFindingCertainty::May));

        let incomplete = TypestateFindingEvidence::new(
            true,
            false,
            false,
            TypestateUncertaintySet::default(),
            false,
        );
        assert!(!incomplete.proof_complete_for(TypestateFindingCertainty::May));
    }

    #[test]
    #[hardwon(
        "43a2c41d9d02: A proven-partial path plus an unproven-complete path cannot be combined into one proven-complete witness."
    )]
    fn incomparable_path_qualities_do_not_invent_a_complete_proof() {
        let mut paths = PathQualityFrontier::singleton(PathQuality::PROVEN_PARTIAL);
        assert!(paths.insert(PathQuality::UNPROVEN_COMPLETE));
        assert!(paths.has_proven_path());
        assert!(paths.has_complete_path());
        assert!(!paths.has_proven_complete_path());

        let aggregate =
            PathEvidenceAggregate::new(paths, TypestateUncertaintySet::default(), false);
        let evidence = finding_evidence(&aggregate, false);

        assert!(evidence.path_proven());
        assert!(!evidence.path_complete());
        assert!(!evidence.proof_complete_for(TypestateFindingCertainty::May));
    }

    #[test]
    #[hardwon(
        "43a2c41d9d02: Completeness from an accepting state cannot be borrowed to certify a different failing terminal path."
    )]
    fn accepting_state_cannot_complete_a_failing_terminal_path() {
        let failing = ProtocolStateId::try_from_index(0).expect("failing state ID");
        let accepting = ProtocolStateId::try_from_index(1).expect("accepting state ID");
        let mut observations = ObservationAggregate::default();
        observations.insert(
            failing,
            PathQualityFrontier::singleton(PathQuality::PROVEN_PARTIAL),
            TypestateUncertaintySet::default(),
            false,
        );
        observations.insert(
            accepting,
            PathQualityFrontier::singleton(PathQuality::PROVEN_COMPLETE),
            TypestateUncertaintySet::default().with(TypestateUncertainty::IncompleteAnalysis),
            true,
        );

        let evidence = terminal_finding_evidence(&[accepting], &observations, false, true);

        assert!(evidence.path_proven());
        assert!(!evidence.path_complete());
        assert!(evidence.uncertainty().is_empty());
        assert!(!evidence.abstained());
        assert!(!evidence.proof_complete_for(TypestateFindingCertainty::May));
    }

    #[test]
    #[hardwon(
        "#2313: An expectation with only accepting observations produces no synthetic terminal violation; observed incomplete failures remain inconclusive."
    )]
    fn terminal_expectations_require_an_observed_failing_state() {
        assert_eq!(
            terminal_finding_certainty(ProtocolAnalysisMode::May, false, 0, 1, false, false),
            None
        );
        assert_eq!(
            terminal_finding_certainty(ProtocolAnalysisMode::Must, false, 0, 1, false, false),
            None
        );
        assert_eq!(
            terminal_finding_certainty(ProtocolAnalysisMode::May, false, 1, 1, false, false),
            Some(TypestateFindingCertainty::Inconclusive)
        );
        assert_eq!(
            terminal_finding_certainty(ProtocolAnalysisMode::May, true, 1, 1, false, true),
            Some(TypestateFindingCertainty::Inconclusive)
        );
        assert_eq!(
            terminal_finding_certainty(ProtocolAnalysisMode::May, true, 1, 1, true, true),
            Some(TypestateFindingCertainty::May)
        );
        assert_eq!(
            terminal_finding_certainty(ProtocolAnalysisMode::Must, true, 1, 1, false, true),
            Some(TypestateFindingCertainty::Must)
        );
    }

    #[test]
    fn clean_may_evidence_survives_an_uncertain_parallel_path() {
        let paths = PathQualityFrontier::singleton(PathQuality::PROVEN_COMPLETE);
        let mut aggregate =
            ViolationAggregate::new(paths, TypestateUncertaintySet::default(), false);
        aggregate.merge(
            paths,
            TypestateUncertaintySet::default().with(TypestateUncertainty::IncompleteAnalysis),
            false,
        );

        assert_eq!(
            error_transition_certainty(ProtocolAnalysisMode::May, false, &aggregate, false),
            TypestateFindingCertainty::May
        );
        assert!(!aggregate.uncertainty.is_empty());
    }

    #[test]
    fn proven_partial_terminal_evidence_retains_a_may_witness() {
        let clean_partial = FindingWitnessTarget {
            reached_index: 0,
            quality: PathQuality::PROVEN_PARTIAL,
            uncertainty: TypestateUncertaintySet::default(),
            abstained: false,
        };
        let uncertain_complete = FindingWitnessTarget {
            reached_index: 1,
            quality: PathQuality::PROVEN_COMPLETE,
            uncertainty: TypestateUncertaintySet::default()
                .with(TypestateUncertainty::IncompleteAnalysis),
            abstained: false,
        };
        let mut targets = FindingWitnessTargets::default();
        targets.insert(clean_partial);
        targets.insert(uncertain_complete);

        assert!(!clean_partial.is_definitive());
        assert!(clean_partial.supports_may());
        assert_eq!(targets.uncertainty_witness(), Some(uncertain_complete));
        assert_eq!(targets.may_witness(), Some(clean_partial));
        assert_eq!(targets.preferred(), Some(clean_partial));
    }

    #[test]
    fn may_merge_prefers_clean_proven_evidence_even_when_partial() {
        let uncertain = FindingWitnessTarget {
            reached_index: 0,
            quality: PathQuality::PROVEN_COMPLETE,
            uncertainty: TypestateUncertaintySet::default()
                .with(TypestateUncertainty::IncompleteAnalysis),
            abstained: false,
        };
        let clean_partial = FindingWitnessTarget {
            reached_index: 1,
            quality: PathQuality::PROVEN_PARTIAL,
            uncertainty: TypestateUncertaintySet::default(),
            abstained: false,
        };

        assert!(should_replace_merged_witness(
            uncertain,
            clean_partial,
            TypestateFindingCertainty::May
        ));
        assert!(!should_replace_merged_witness(
            clean_partial,
            uncertain,
            TypestateFindingCertainty::May
        ));
    }

    #[test]
    fn inconclusive_merge_prefers_the_witness_that_explains_uncertainty() {
        let clean = FindingWitnessTarget {
            reached_index: 0,
            quality: PathQuality::PROVEN_COMPLETE,
            uncertainty: TypestateUncertaintySet::default(),
            abstained: false,
        };
        let uncertain = FindingWitnessTarget {
            reached_index: 1,
            quality: PathQuality::UNPROVEN_PARTIAL,
            uncertainty: TypestateUncertaintySet::default(),
            abstained: false,
        };

        assert!(should_replace_merged_witness(
            clean,
            uncertain,
            TypestateFindingCertainty::Inconclusive
        ));
        assert!(!should_replace_merged_witness(
            uncertain,
            clean,
            TypestateFindingCertainty::Inconclusive
        ));
    }
}
