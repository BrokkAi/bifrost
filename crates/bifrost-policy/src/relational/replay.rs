//! Candidate and group-key replay over the ordinary row evaluator.
//!
//! Source callbacks execute bounded queries with typed equality constraints.
//! A join requests only keys carried by its left input. Group replay starts
//! again with all peers of the candidate's key, rather than counting just the
//! candidate. No replay state is used by normal policy evaluation.

use super::*;
use crate::explain::ExplanationOutcome;

pub(crate) type ReplayConstraints = Vec<(IrColumn, Option<RowScalar>)>;
type ScopedReplayConstraints = Vec<(IrColumn, ScopedValue)>;

#[derive(Debug)]
pub(crate) struct ReplayInput {
    pub rows: Vec<UnitRowItem>,
    pub coverage: RelationCoverage,
}

#[derive(Debug)]
pub(crate) struct ReplayObservation {
    pub label: String,
    pub outcome: ExplanationOutcome,
    pub actual: String,
    pub reasons: Vec<PolicyIncompleteReason>,
    pub representative: Option<String>,
}

#[derive(Debug)]
pub(crate) struct CandidateReplay {
    pub outcome: ExplanationOutcome,
    pub observations: Vec<ReplayObservation>,
    pub publishing_assertion: Option<PolicyAssertId>,
}

/// Replay a lowered left-deep plan. The source row indexes are the candidate's
/// structured lineage in the first binding, not indexes into other bindings.
#[cfg(test)]
pub(crate) fn replay_candidate_ir(
    plan: &RelationalPlanIr,
    seed: ReplayInput,
    candidate_rows: &[usize],
    load: &mut impl FnMut(&RowBindingName, &ReplayConstraints) -> EvalResult<ReplayInput>,
    cancellation: Option<&CancellationToken>,
) -> EvalResult<CandidateReplay> {
    replay_candidate_ir_with_may_evidence(
        plan,
        seed,
        candidate_rows,
        load,
        cancellation,
        MayEvidencePolicy::WithholdAsObligation,
    )
}

pub(crate) fn replay_candidate_ir_with_may_evidence(
    plan: &RelationalPlanIr,
    seed: ReplayInput,
    candidate_rows: &[usize],
    load: &mut impl FnMut(&RowBindingName, &ReplayConstraints) -> EvalResult<ReplayInput>,
    cancellation: Option<&CancellationToken>,
    may_evidence: MayEvidencePolicy,
) -> EvalResult<CandidateReplay> {
    // This boundary accepts the lowered source/join/group form, including
    // left joins. Fail at construction if a caller bypasses lowering.
    let mut chain = IrRelationId(0);
    for relation in &plan.relations {
        match &relation.op {
            IrRelationOp::Source { .. } => {}
            IrRelationOp::Join { left, right, .. } => {
                assert_eq!(*left, chain, "candidate replay requires a left-deep plan");
                assert!(matches!(
                    plan.relations[right.index()].op,
                    IrRelationOp::Source { .. }
                ));
                chain = relation.id;
            }
            IrRelationOp::Group { input, .. } => assert_eq!(*input, chain),
            IrRelationOp::Project { .. } | IrRelationOp::Filter { .. } => {
                return Err(RelationalAssertionEvaluationError::InvalidPlan {
                    message: "candidate replay requires query-local projections and filters in source bindings".to_string(),
                });
            }
        }
    }
    let mut state = EvalState {
        memory_budget: ExecutionMemoryBudget::unlimited(),
        limits: plan.limits,
        comparisons: 0,
        limit_exceeded: false,
        relation_wide_limit_exceeded: false,
        memory_budget_refused: false,
        work: RelationalEvaluationWork::default(),
        cancellation,
        file_inputs: None,
        owner_proof: None,
        may_evidence,
    };
    state.check_cancelled()?;
    let mut observations = Vec::new();
    let first = &plan.relations[0];
    let mut source = materialize(plan, first.id, &seed, &mut state)?;
    source.tuples.retain(|tuple| {
        tuple
            .contributors
            .iter()
            .flatten()
            .any(|row| candidate_rows.contains(&row.row))
    });
    // This relation enumerates known candidate lineages. Its coverage still
    // records missing/unknown seed rows; presence never upgrades absence.
    let candidate = replay_chain(plan, source, load, &mut state, &mut observations)?;
    if candidate.tuples.is_empty() {
        let outcome = if candidate.coverage.is_exhaustive() {
            ExplanationOutcome::Failed
        } else {
            ExplanationOutcome::Unknown
        };
        if observations.is_empty() {
            observations.push(ReplayObservation {
                label: "candidate_rows".to_string(),
                outcome,
                actual: "no materialized row establishes the candidate's referenced fields"
                    .to_string(),
                reasons: candidate.coverage.incomplete_reasons(),
                representative: None,
            });
        }
        return Ok(CandidateReplay {
            outcome,
            observations,
            publishing_assertion: None,
        });
    }

    let mut verdicts = Vec::new();
    let mut publishing_assertion = None;
    let track_publishing_assertion = plan
        .assertions
        .iter()
        .any(|assertion| assertion.declared_inconclusive.is_some());
    for relation in &plan.relations {
        let IrRelationOp::Group {
            input,
            by,
            aggregates,
        } = &relation.op
        else {
            continue;
        };
        let group_schema = &plan.relation(*input).expect("validated group input").schema;
        let site_group = by.iter().any(|column| {
            group_schema
                .field(column)
                .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue)
        });
        let key_indices = by
            .iter()
            .map(|column| {
                candidate
                    .index_of(column)
                    .expect("validated group key is materialized")
            })
            .collect::<Vec<_>>();
        let mut keys = candidate
            .tuples
            .iter()
            .map(|tuple| {
                key_indices
                    .iter()
                    .map(|&index| scoped_value(tuple, index, candidate.scoped[index]))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        keys.sort();
        keys.dedup();
        for key in keys {
            state.check_cancelled()?;
            if by.iter().zip(&key).any(|(column, (value, _))| {
                value.is_none()
                    && group_schema
                        .field(column)
                        .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue)
            }) {
                verdicts.push(ExplanationOutcome::Unknown);
                observations.push(ReplayObservation {
                    label: format!("group:{}", relation.name),
                    outcome: ExplanationOutcome::Unknown,
                    actual: "group key has no written site".into(),
                    reasons: vec![PolicyIncompleteReason::CapabilityIncomplete],
                    representative: None,
                });
                continue;
            }
            // Witness soundness here tracks row coverage/availability only;
            // explicit `may` policy is resolved from the reconstructed group so
            // querying a `may` candidate matches ordinary evaluation when
            // definite peers decide the group's assertion.
            let candidate_witnessed = candidate.tuples.iter().any(|tuple| {
                tuple.witness_sound
                    && key_indices.iter().zip(&key).all(|(&index, value)| {
                        scoped_value(tuple, index, candidate.scoped[index]) == *value
                    })
            });
            // Only constraints on the initial source can be pushed before a
            // left/anti join without changing its absence semantics. Remaining
            // columns are checked on joined tuples before folding the group.
            let constraints = by
                .iter()
                .cloned()
                .zip(key.iter().map(|(value, _)| value.clone()))
                .filter(|(column, _)| first.schema.field(column).is_some())
                .collect();
            let IrRelationOp::Source { binding, .. } = &first.op else {
                unreachable!("a lowered row plan starts with its source")
            };
            let unfiltered = Vec::new();
            let peers = load(
                binding,
                if site_group {
                    &unfiltered
                } else {
                    &constraints
                },
            )?;
            let peers = materialize(plan, first.id, &peers, &mut state)?;
            let mut peers = replay_chain(plan, peers, load, &mut state, &mut Vec::new())?;
            let site_indices = by
                .iter()
                .filter(|column| {
                    group_schema
                        .field(column)
                        .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue)
                })
                .filter_map(|column| peers.index_of(column))
                .collect::<Vec<_>>();
            peers.tuples.retain(|tuple| {
                if site_indices
                    .iter()
                    .any(|&index| tuple.values[index].is_none())
                {
                    return true;
                }
                key_indices
                    .iter()
                    .zip(&key)
                    .all(|(&index, (value, scope))| {
                        scoped_value(tuple, index, peers.scoped[index])
                            == (value.clone(), scope.clone())
                    })
            });
            let grouped = evaluate_group(
                plan,
                &peers,
                relation.id,
                by,
                aggregates,
                &binding_declaration_order(plan),
                &HashMap::new(),
                &mut state,
            )?;
            for assertion in plan
                .assertions
                .iter()
                .filter(|assertion| assertion.relation == relation.id)
            {
                let value_index = grouped
                    .index_of(&assertion.column)
                    .expect("validated aggregate");
                let aggregate_index = value_index.checked_sub(by.len());
                let aggregate_entry = grouped.aggregate_evidence(0, aggregate_index);
                let tuple = grouped.tuples.first();
                let actual = tuple.and_then(|tuple| tuple.values[value_index].as_ref());
                let mut reasons = grouped.coverage.incomplete_reasons();
                reasons.extend(grouped.witness_reasons.iter().copied());
                if !candidate_witnessed {
                    reasons.extend(candidate.witness_reasons.iter().copied());
                    reasons.extend(candidate.coverage.incomplete_reasons());
                }
                let may_reasons = aggregate_entry.map_or_else(
                    || tuple.map_or(&MayEvidence::Definite, |tuple| &tuple.may_evidence),
                    |entry| &entry.may_evidence,
                );
                let definite_verdict = tuple.and_then(|tuple| {
                    definite_lower_bound_verdict(
                        assertion.cardinality,
                        tuple.witness_sound,
                        aggregate_entry
                            .and_then(|entry| entry.definite_lower_bound.as_ref())
                            .map(|(value, _)| *value),
                    )
                });
                let (tuple_witnessed, may_blocked) = tuple.map_or((false, false), |tuple| {
                    evidence_is_witnessed(tuple.witness_sound, may_reasons, may_evidence)
                });
                let mut outcome = if let Some(RowScalar::Integer(value)) = actual {
                    let passes = cardinality_satisfied_by(assertion.cardinality, *value);
                    if !candidate_witnessed {
                        ExplanationOutcome::Unknown
                    } else if let Some(verdict) = definite_verdict {
                        match verdict {
                            DefiniteLowerBoundVerdict::Violated(_) => ExplanationOutcome::Satisfied,
                            DefiniteLowerBoundVerdict::Satisfied => ExplanationOutcome::Failed,
                        }
                    } else if verdict_obligation(
                        assertion,
                        aggregates,
                        tuple_witnessed,
                        grouped.coverage.is_exhaustive(),
                        *value,
                    )
                    .is_some()
                    {
                        ExplanationOutcome::Unknown
                    } else if passes {
                        ExplanationOutcome::Failed
                    } else {
                        ExplanationOutcome::Satisfied
                    }
                } else if grouped.coverage.is_exhaustive() {
                    // Empty keyed inputs do not manufacture a zero-count group.
                    ExplanationOutcome::Failed
                } else {
                    ExplanationOutcome::Unknown
                };
                let withheld_may = outcome == ExplanationOutcome::Unknown && may_blocked;
                let declared = outcome == ExplanationOutcome::Satisfied
                    && assertion.declared_inconclusive.is_some();
                if declared {
                    outcome = ExplanationOutcome::Unknown;
                    reasons.push(PolicyIncompleteReason::DeclaredInconclusive);
                }
                if withheld_may {
                    reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
                }
                if state.memory_budget_refused {
                    reasons.push(PolicyIncompleteReason::ExecutionMemoryBudget);
                }
                reasons.sort();
                reasons.dedup();
                verdicts.push(outcome);
                if track_publishing_assertion
                    && outcome == ExplanationOutcome::Satisfied
                    && publishing_assertion.is_none()
                {
                    publishing_assertion = Some(assertion.id.clone());
                }
                let mut detail = if declared {
                    format!(
                        "{}; violation declared inconclusive by the policy; ",
                        assertion
                            .declared_inconclusive
                            .as_deref()
                            .expect("declared reason")
                    )
                } else {
                    String::new()
                };
                detail.push_str(&format!(
                    "assertion {}; group key {key:?}; aggregate {actual:?}; cardinality {:?}; outcome describes whether a violation is established",
                    assertion.id, assertion.cardinality
                ));
                if let Some(DefiniteLowerBoundVerdict::Violated(definite_value)) = definite_verdict
                    && candidate_witnessed
                {
                    detail.push_str(&format!(
                        "; violation independently proved by definite rows (definite lower bound >= {definite_value})"
                    ));
                } else if withheld_may {
                    detail.push_str(
                        "; verdict withheld because evidence is only may under the policy on-unknown verdict",
                    );
                }
                let representative = tuple.and_then(|tuple| {
                    if !candidate_witnessed {
                        None
                    } else if tuple_witnessed {
                        Some(format!("{:?} = {:?}", grouped.layout, tuple.values))
                    } else if let Some(DefiniteLowerBoundVerdict::Violated(definite_value)) =
                        definite_verdict
                    {
                        let mut values = tuple.values.clone();
                        values[value_index] = Some(RowScalar::Integer(definite_value));
                        Some(format!(
                            "{:?} = {:?} (aggregate {} is a definite lower bound >= {definite_value})",
                            grouped.layout, values, assertion.aggregate
                        ))
                    } else {
                        None
                    }
                });
                observations.push(ReplayObservation {
                    label: format!("group:{}:{}", relation.name, assertion.aggregate),
                    outcome,
                    actual: detail,
                    reasons,
                    representative,
                });
            }
        }
    }
    state.check_cancelled()?;
    let outcome = if verdicts.contains(&ExplanationOutcome::Satisfied) {
        ExplanationOutcome::Satisfied
    } else if verdicts.is_empty() || verdicts.contains(&ExplanationOutcome::Unknown) {
        ExplanationOutcome::Unknown
    } else {
        ExplanationOutcome::Failed
    };
    Ok(CandidateReplay {
        outcome,
        observations,
        publishing_assertion,
    })
}

fn materialize(
    plan: &RelationalPlanIr,
    id: IrRelationId,
    input: &ReplayInput,
    state: &mut EvalState<'_>,
) -> EvalResult<EvalRelation> {
    let IrRelationOp::Source { binding, .. } = &plan.relations[id.index()].op else {
        unreachable!("lowered join operands are binding sources")
    };
    let input = RelationalInput {
        binding,
        rows: &input.rows,
        coverage: input.coverage.clone(),
    };
    load_rows(
        plan,
        id,
        binding,
        state.limits.max_source_rows,
        RelationCoverage::exhaustive(),
        Vec::new(),
        CoveragePartition::query_scope(),
        UnknownInputEvidence::default(),
        &HashMap::from([(binding.as_str(), &input)]),
        &referenced_columns(plan),
        state,
    )
}

fn replay_chain(
    plan: &RelationalPlanIr,
    mut left: EvalRelation,
    load: &mut impl FnMut(&RowBindingName, &ReplayConstraints) -> EvalResult<ReplayInput>,
    state: &mut EvalState<'_>,
    observations: &mut Vec<ReplayObservation>,
) -> EvalResult<EvalRelation> {
    for relation in &plan.relations {
        let IrRelationOp::Join {
            right, kind, on, ..
        } = &relation.op
        else {
            continue;
        };
        let IrRelationOp::Source { binding, .. } = &plan.relations[right.index()].op else {
            unreachable!("lowered joins have source right operands")
        };
        if left.tuples.is_empty() {
            let empty = ReplayInput {
                rows: Vec::new(),
                coverage: RelationCoverage::exhaustive(),
            };
            let right_relation = materialize(plan, *right, &empty, state)?;
            left = evaluate_join(plan, &left, &right_relation, relation.id, *kind, on, state)?;
            continue;
        }
        let right_schema = &plan.relations[right.index()].schema;
        let site_key = on.iter().any(|key| {
            right_schema
                .field(&key.right)
                .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue)
        });
        let mut buckets: Vec<(ScopedReplayConstraints, Vec<EvalTuple>)> = Vec::new();
        let mut indexes = HashMap::new();
        for tuple in &left.tuples {
            state.check_cancelled()?;
            let scoped_constraints: ScopedReplayConstraints = on
                .iter()
                .map(|key| {
                    let left_index = left.index_of(&key.left).expect("validated join key");
                    let same_file = left.scoped[left_index]
                        && right_schema
                            .field(&key.right)
                            .is_some_and(|field| field.row_file_scoped);
                    (
                        key.right.clone(),
                        scoped_value(tuple, left_index, same_file),
                    )
                })
                .collect();
            let next = buckets.len();
            let index = *indexes.entry(scoped_constraints.clone()).or_insert(next);
            if index == next {
                buckets.push((scoped_constraints, Vec::new()));
            }
            buckets[index].1.push(tuple.clone());
        }
        let mut combined: Option<EvalRelation> = None;
        for (scoped_constraints, tuples) in buckets {
            state.check_cancelled()?;
            let constraints: ReplayConstraints = scoped_constraints
                .iter()
                .map(|(column, (value, _))| (column.clone(), value.clone()))
                .collect();
            let input = if state.comparisons >= state.limits.max_join_comparisons {
                state.limit_exceeded = true;
                state.relation_wide_limit_exceeded = true;
                ReplayInput {
                    rows: Vec::new(),
                    coverage: RelationCoverage::row_budget(),
                }
            } else {
                // A key-constrained read can hide unwritten sites, which must
                // still block absence for a site-value comparison.
                let unfiltered = Vec::new();
                load(binding, if site_key { &unfiltered } else { &constraints })?
            };
            let right_relation = materialize(plan, *right, &input, state)?;
            let scoped_left = EvalRelation {
                layout: left.layout.clone(),
                scoped: left.scoped.clone(),
                tuples,
                coverage: left.coverage.clone(),
                witness_reasons: left.witness_reasons.clone(),
                witness_partition: left.witness_partition.clone(),
                unknown_inputs: left.unknown_inputs,
                file_partitioned: None,
                _memory_reservation: MemoryReservation::empty(),
                aggregate_evidence: None,
            };
            let mut joined = evaluate_join(
                plan,
                &scoped_left,
                &right_relation,
                relation.id,
                *kind,
                on,
                state,
            )?;
            let matching = right_relation.tuples.iter().find(|tuple| {
                on.iter()
                    .zip(&scoped_constraints)
                    .all(|(join_key, (column, expected))| {
                        let right_index = right_relation.index_of(column).expect("validated key");
                        let left_index = scoped_left
                            .index_of(&join_key.left)
                            .expect("validated join key");
                        let same_file =
                            scoped_left.scoped[left_index] && right_relation.scoped[right_index];
                        if right_schema.field(column).is_some_and(|field| {
                            field.scalar_type == CodeQueryRowScalarType::SiteValue
                        }) && (expected.0.is_none() || tuple.values[right_index].is_none())
                        {
                            return false;
                        }
                        scoped_value(tuple, right_index, same_file) == *expected
                    })
            });
            let outcome = if matching.is_some_and(|tuple| tuple.witness_sound) {
                ExplanationOutcome::Satisfied
            } else if right_relation.coverage.is_exhaustive()
                && joined.unknown_inputs.is_empty()
                && !state.limit_exceeded
                && !state.memory_budget_refused
            {
                ExplanationOutcome::Failed
            } else {
                ExplanationOutcome::Unknown
            };
            let mut reasons = right_relation.coverage.incomplete_reasons();
            if !joined.unknown_inputs.is_empty() {
                reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
            }
            reasons.extend(right_relation.witness_reasons.iter().copied());
            if state.limit_exceeded {
                reasons.push(PolicyIncompleteReason::PipelineRowBudget);
            }
            if state.memory_budget_refused {
                reasons.push(PolicyIncompleteReason::ExecutionMemoryBudget);
            }
            reasons.sort();
            reasons.dedup();
            observations.push(ReplayObservation {
                label: format!("{}_join", kind.label()),
                outcome,
                actual: format!(
                    "{}: key {constraints:?}; matching row {}; candidate output {}",
                    relation.name,
                    if matching.is_some() {
                        "exists"
                    } else {
                        "absent"
                    },
                    if joined.tuples.is_empty() {
                        "removed"
                    } else {
                        "retained"
                    }
                ),
                reasons,
                representative: matching
                    .map(|tuple| format!("{:?} = {:?}", right_relation.layout, tuple.values)),
            });
            // An anti join that removed a witnessed candidate by a known
            // match is decisive even when other right rows remain unknown.
            // Conversely an empty inner/semi join needs right coverage.
            if joined.tuples.is_empty()
                && *kind == IrJoinKind::Anti
                && matching.is_some_and(|tuple| tuple.witness_sound)
            {
                joined.coverage = scoped_left.coverage.clone();
            }
            if let Some(combined) = &mut combined {
                combined.coverage = combined.coverage.clone().meet(joined.coverage);
                combined.witness_reasons.extend(joined.witness_reasons);
                combined.unknown_inputs.extend(&joined.unknown_inputs);
                let remaining = state
                    .limits
                    .max_joined_rows
                    .saturating_sub(combined.tuples.len());
                if joined.tuples.len() > remaining {
                    combined.coverage = state.truncate(combined.coverage.clone());
                }
                combined
                    .tuples
                    .extend(joined.tuples.into_iter().take(remaining));
            } else {
                combined = Some(joined);
            }
        }
        left = combined.expect("nonempty left input has at least one key bucket");
    }
    Ok(left)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::definition::AssertCardinality;
    use crate::relational::tests::{argument, join_plan};

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16266: replay join lost the reason for a memory refusal"
    )]
    fn replay_join_memory_refusal_reports_unknown_reason() {
        let plan = join_plan(IrJoinKind::Inner, AssertCardinality::AtMost(0));
        let mut state = EvalState {
            memory_budget: ExecutionMemoryBudget::unlimited(),
            limits: plan.limits,
            comparisons: 0,
            limit_exceeded: false,
            relation_wide_limit_exceeded: false,
            memory_budget_refused: false,
            work: RelationalEvaluationWork::default(),
            cancellation: None,
            file_inputs: None,
            owner_proof: None,
            may_evidence: MayEvidencePolicy::WithholdAsObligation,
        };
        let seed = ReplayInput {
            rows: vec![argument("left", "candidate", 0, None, false)],
            coverage: RelationCoverage::exhaustive(),
        };
        let left = materialize(&plan, IrRelationId(0), &seed, &mut state).unwrap();
        assert_eq!(left.tuples.len(), 1);
        state.memory_budget = ExecutionMemoryBudget::new(1, None);
        assert!(state.memory_budget.try_reserve(2).is_err());
        state.truncate_relation_for_memory(RelationCoverage::exhaustive(), &mut None);
        state.memory_budget = ExecutionMemoryBudget::unlimited();
        let mut observations = Vec::new();
        let result = replay_chain(
            &plan,
            left,
            &mut |_, _| {
                Ok(ReplayInput {
                    rows: Vec::new(),
                    coverage: RelationCoverage::exhaustive(),
                })
            },
            &mut state,
            &mut observations,
        )
        .unwrap();
        assert!(result.tuples.is_empty());
        let join = observations
            .iter()
            .find(|observation| observation.label.ends_with("_join"))
            .expect("join was replayed");
        assert_eq!(join.outcome, ExplanationOutcome::Unknown);
        assert_eq!(
            join.reasons,
            vec![PolicyIncompleteReason::ExecutionMemoryBudget]
        );
    }
}
