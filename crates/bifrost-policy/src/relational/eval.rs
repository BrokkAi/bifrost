//! Bounded evaluation of a validated relational plan.
//!
//! All mutable evaluation state lives here: the materialized relations, the
//! shared comparison budget, and the obligations an assertion could not
//! discharge. Every operator is bounded, every bound that trips is recorded as
//! coverage rather than being silently absorbed, and the output order is one
//! sort over group keys rather than any map's iteration order.
//!
//! The verdict rules are the point of the module. A relational assertion is not
//! simply "did the number match": whether a verdict may be published depends on
//! what the rows prove.
//!
//! | verdict                            | claim    | publishable when                    |
//! |------------------------------------|----------|-------------------------------------|
//! | `at-most`/`exactly` exceeded        | presence | contributing rows are witness-sound |
//! | `at-least`/`exactly` under bound    | absence  | rows witness-sound and coverage exhaustive |
//! | clean `at-most`/`exactly`           | absence  | rows witness-sound and coverage exhaustive |
//! | clean `at-least`                    | presence | contributing rows are witness-sound |
//!
//! A verdict that cannot be published is not silently dropped: it becomes an
//! unmet obligation carrying the typed reasons that blocked it.

#[path = "replay.rs"]
mod replay;
pub(crate) use replay::{ReplayConstraints, ReplayInput, replay_candidate_ir};

use brokk_bifrost_analysis::CancellationToken;
use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, MemoryBudgetExceeded, MemoryReservation,
};
use std::collections::{BTreeSet, HashMap, HashSet, hash_map::Entry};
use std::sync::Arc;

use brokk_bifrost_rql_api::structural::rows::CodeQueryRowScalarType;
use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowItem;

use crate::definition::{
    AssertCardinality, PolicyAssertId, RowBindingName, RowGroupName, RowLiteral,
};
use crate::finding::{CertaintyReason, FindingCertainty, PolicyIncompleteReason};

use super::coverage::{
    CoveragePartition, FilePartitionedCoverage, FilePartitionedInput,
    MAX_RETAINED_RELATIONAL_OBLIGATIONS, RelationCoverage, RelationalInput, RelationalObligation,
    RelationalObligationKind, row_file,
};
use super::ir::{
    DEFAULT_MAX_REPRESENTATIVE_TUPLES, IrAggregate, IrAggregateOp, IrColumn, IrCompareOp,
    IrJoinKind, IrOperand, IrOrderedSequence, IrPredicate, IrRelationId, IrRelationOp, IrSchema,
    RelationalPlanIr, RowScalar, index_of_column, row_literal_type,
};
use super::lower::OwnerJoinProof;

/// One row of one binding that contributed to a violated group, addressed by
/// its index into that binding's executed row set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationalViolationRow {
    pub binding: RowBindingName,
    pub row: usize,
}

/// The default number of contributing tuples a violation retains for
/// diagnostics. The aggregate value already states the complete count;
/// representatives exist so a finding can point at exact source ranges, not to
/// enumerate the group. Each plan may override this in `IrLimits`.
pub const MAX_VIOLATION_REPRESENTATIVE_TUPLES: usize = DEFAULT_MAX_REPRESENTATIVE_TUPLES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationalAssertionViolation {
    pub assertion: PolicyAssertId,
    pub group: RowGroupName,
    pub key: Vec<Option<RowScalar>>,
    pub actual: u64,
    pub certainty: FindingCertainty,
    /// Bounded contributing tuples of the violated group. Each tuple lists its
    /// rows in binding declaration order.
    pub representatives: Vec<Vec<RelationalViolationRow>>,
}

/// One assertion whose group relation held no group at all, over a relation
/// whose coverage was exhaustive.
///
/// An assertion over no group cannot be violated, so the verdict is satisfied,
/// but it is satisfied vacuously: the policy's own selection matched nothing in
/// the scanned workspace. That is the same statement #2659 settled for a taint
/// endpoint set that bound nothing, and it gets the same answer -- the run
/// stays complete and clean, and the report carries an advisory note so a
/// reader can tell a vacuous verdict from a proven one.
///
/// The exhaustive coverage is what separates this from an unmet obligation. An
/// empty group relation whose coverage is short means no group was *observed*,
/// which is a claim about rows nobody read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VacuousAssertion {
    pub assertion: PolicyAssertId,
    pub group: RowGroupName,
}

/// What one relational plan concluded.
///
/// `violations` holds only verdicts the rows prove; anything the coverage rules
/// blocked is in `unmet_obligations` instead, so a caller can never mistake a
/// suppressed verdict for a clean one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationalAssertionEvaluation {
    pub violations: Vec<RelationalAssertionViolation>,
    /// Verdicts the plan could not publish, in deterministic order.
    pub unmet_obligations: Vec<RelationalObligation>,
    /// Assertions that had no group to judge over an exhaustive relation, in
    /// plan order. Their verdicts are clean and vacuous.
    pub vacuous_assertions: Vec<VacuousAssertion>,
    pub obligations_truncated: bool,
    pub omitted_obligations_lower_bound: u64,
    /// Whether every bound relation was exhaustively covered and no plan bound
    /// tripped. A false value never invalidates a published violation; it makes
    /// the run non-reliable.
    pub exhaustive: bool,
    /// Plan-wide coverage reasons, including stops before any assertion exists.
    pub incomplete_reasons: Vec<PolicyIncompleteReason>,
    pub limit_exceeded: bool,
    pub memory_budget_refused: bool,
    /// Row-engine work beyond the CodeQuery scans that produced the inputs.
    pub work: RelationalEvaluationWork,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RelationalEvaluationWork {
    pub input_rows: u64,
    pub materialized_rows: u64,
    pub join_key_probes: u64,
    pub produced_groups: u64,
    pub assertion_checks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelationalAssertionEvaluationError {
    /// Cooperative stop, consumed by the plan evaluation boundary.
    Cancelled,
    MissingInput {
        binding: String,
    },
    DisconnectedJoin {
        binding: String,
    },
    MissingTupleBinding {
        binding: String,
    },
    MissingAggregate {
        group: String,
        aggregate: String,
    },
    RowField {
        binding: String,
        field: String,
    },
    /// A registered field was present on the row but its evidence was
    /// unavailable. This is distinct from a missing field and is consumed by
    /// `load_rows` as an incomplete row rather than as a runtime failure.
    RowFieldUnavailable {
        binding: String,
        field: String,
    },
    /// The plan could not be lowered or did not validate. A decoded policy is
    /// validated at load, so this is an internal invariant failure.
    InvalidPlan {
        message: String,
    },
}

impl std::fmt::Display for RelationalAssertionEvaluationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("relational evaluation cancelled"),
            Self::MissingInput { binding } => {
                write!(formatter, "no executed rows for binding `{binding}`")
            }
            Self::DisconnectedJoin { binding } => {
                write!(formatter, "join reads unjoined binding `{binding}`")
            }
            Self::MissingTupleBinding { binding } => {
                write!(formatter, "row tuple does not bind `{binding}`")
            }
            Self::MissingAggregate { group, aggregate } => {
                write!(formatter, "group `{group}` computed no `{aggregate}`")
            }
            Self::RowField { binding, field } => {
                write!(formatter, "binding `{binding}` has no field `{field}`")
            }
            Self::RowFieldUnavailable { binding, field } => write!(
                formatter,
                "binding `{binding}` field `{field}` has unavailable evidence"
            ),
            Self::InvalidPlan { message } => {
                write!(formatter, "invalid relational plan: {message}")
            }
        }
    }
}

impl std::error::Error for RelationalAssertionEvaluationError {}

type EvalResult<T> = Result<T, RelationalAssertionEvaluationError>;

/// One derived tuple.
#[derive(Debug, Clone)]
struct EvalTuple {
    row_file: Option<Arc<str>>,
    /// Values positioned by the owning relation's layout.
    values: Vec<Option<RowScalar>>,
    /// The file each row-file-scoped column's value came from, positioned
    /// like `values`; `None` for every other column (#15052).
    scopes: Vec<Option<Arc<str>>>,
    /// The source rows behind this tuple. A base or joined tuple carries one
    /// entry; a grouped tuple carries its bounded representative tuples.
    contributors: Vec<Vec<RelationalViolationRow>>,
    /// Whether this tuple's presence is established. See `coverage`.
    witness_sound: bool,
    /// The local evidence that blocked this tuple's witness.
    witness_gap: Option<Arc<RelationCoverage>>,
    // Independent of coverage and kept across every operator, including rows
    // omitted from the bounded representative list.
    may_reasons: Vec<CertaintyReason>,
    /// Owner-specific completeness on the final certified group only.
    owner_exhaustive: Option<bool>,
}

/// One materialized relation.
#[derive(Debug)]
struct EvalRelation {
    /// The columns actually materialized, in value order. Columns no operator
    /// reads are not materialized at all, which keeps a wide row domain from
    /// costing anything a plan does not use.
    layout: Vec<IrColumn>,
    /// Whether each layout column's value is unique only within its row's
    /// file, so equality on it also compares the file (#15052).
    scoped: Vec<bool>,
    tuples: Vec<EvalTuple>,
    coverage: RelationCoverage,
    /// Why rows of this relation may not be witness-sound. Empty when every row
    /// is established.
    witness_reasons: Vec<PolicyIncompleteReason>,
    /// The analysis partitions behind `witness_reasons`. An anti join over a
    /// non-exhaustive right relation records the *right* side's partition here,
    /// because that is the solve a reader has to look at, and the relation's
    /// own coverage names only the left side (#3205).
    witness_partition: CoveragePartition,
    /// Whether input rows were omitted because a
    /// referenced field was unavailable. This is separate from coverage:
    /// filters and joins can still retain sound rows from the known subset,
    /// while aggregate values over that subset are not witnesses.
    unknown_inputs: UnknownInputEvidence,
    file_partitioned: Option<FilePartitionedEvalState>,
    _memory_reservation: MemoryReservation,
    /// Per-tuple, per-aggregate bounded representative contributors for grouped
    /// relations (`None` on non-grouped relations so base/filter/join tuples
    /// carry zero extra memory). Indexed by `[tuple_index][aggregate_index]`,
    /// holding contributors only from tuples matching that aggregate's `:where`
    /// predicates (falling back to the group's input tuples only when `:where`
    /// matches no tuple, so absence assertions still retain the group subject).
    aggregate_contributors: Option<Vec<Vec<Vec<Vec<RelationalViolationRow>>>>>,
}

impl EvalRelation {
    fn index_of(&self, column: &IrColumn) -> Option<usize> {
        index_of_column(self.layout.iter(), column)
    }
}

#[derive(Debug, Clone)]
struct FilePartitionedEvalState {
    file_coverage: Option<FilePartitionedCoverage>,
    unknown_inputs_by_file: BTreeSet<Arc<str>>,
    global_unknown_inputs: UnknownInputEvidence,
}

impl FilePartitionedEvalState {
    fn new(file_coverage: Option<FilePartitionedCoverage>) -> Self {
        Self {
            file_coverage,
            unknown_inputs_by_file: BTreeSet::new(),
            global_unknown_inputs: UnknownInputEvidence::default(),
        }
    }

    fn record_unknown(&mut self, file: Option<Arc<str>>) {
        if let Some(coverage) = &mut self.file_coverage {
            coverage.restrict(file.clone(), field_unavailable_coverage());
        }
        match file {
            Some(file) => {
                self.unknown_inputs_by_file.insert(file);
            }
            None => self.global_unknown_inputs.push(),
        }
    }

    fn has_unknown_inputs(&self, file: Option<&str>) -> bool {
        !self.global_unknown_inputs.is_empty()
            || match file {
                Some(file) => self.unknown_inputs_by_file.contains(file),
                None => !self.unknown_inputs_by_file.is_empty(),
            }
    }

    fn join(mut self, right: &Self, kind: IrJoinKind) -> Self {
        if kind != IrJoinKind::Anti {
            self.file_coverage = self
                .file_coverage
                .zip(right.file_coverage.as_ref())
                .map(|(left, right)| left.meet(right));
        }
        self.global_unknown_inputs
            .extend(&right.global_unknown_inputs);
        self.unknown_inputs_by_file
            .extend(right.unknown_inputs_by_file.iter().cloned());
        self
    }
}

fn field_unavailable_coverage() -> RelationCoverage {
    RelationCoverage::incomplete(vec![PolicyIncompleteReason::CapabilityIncomplete])
}

fn meet_witness_gap(
    left: Option<Arc<RelationCoverage>>,
    right: Option<Arc<RelationCoverage>>,
) -> Option<Arc<RelationCoverage>> {
    match (left, right) {
        (Some(left), Some(right)) => {
            Some(Arc::new(left.as_ref().clone().meet(right.as_ref().clone())))
        }
        (left, right) => left.or(right),
    }
}

/// One equality-key component: the value, and its file when the comparison
/// is between row-file-scoped ids (#15052).
type ScopedValue = (Option<RowScalar>, Option<Arc<str>>);

fn scalar_heap_bytes(value: &RowScalar) -> usize {
    match value {
        RowScalar::StableId(value)
        | RowScalar::String(value)
        | RowScalar::ConstrainedEnum(value)
        | RowScalar::DeclarationIdentity(value) => value.capacity(),
        RowScalar::StringList(values) => {
            values.capacity() * size_of::<String>()
                + values.iter().map(String::capacity).sum::<usize>()
        }
        RowScalar::IntegerList(values) => values.capacity() * size_of::<u64>(),
        RowScalar::SiteValue(value) => match value {
            brokk_bifrost_rql_api::structural::results::SiteConstant::Str(value)
            | brokk_bifrost_rql_api::structural::results::SiteConstant::Int {
                magnitude: value,
                ..
            } => value.len(),
            brokk_bifrost_rql_api::structural::results::SiteConstant::Bool(_)
            | brokk_bifrost_rql_api::structural::results::SiteConstant::Null => 0,
        },
        RowScalar::Integer(_) | RowScalar::Boolean(_) => 0,
    }
}

fn contributor_rows_heap_bytes(rows: &[RelationalViolationRow]) -> usize {
    size_of_val(rows)
        + rows
            .iter()
            .map(|row| row.binding.as_str().len())
            .sum::<usize>()
}

fn contributors_bytes(contributors: &[Vec<RelationalViolationRow>]) -> usize {
    contributors
        .iter()
        .map(|rows| {
            rows.capacity() * size_of::<RelationalViolationRow>()
                + rows
                    .iter()
                    .map(|row| row.binding.as_str().len())
                    .sum::<usize>()
        })
        .sum::<usize>()
}

fn eval_tuple_bytes(tuple: &EvalTuple) -> usize {
    size_of::<EvalTuple>()
        + tuple.values.capacity() * size_of::<Option<RowScalar>>()
        + tuple
            .values
            .iter()
            .flatten()
            .map(scalar_heap_bytes)
            .sum::<usize>()
        + tuple.scopes.capacity() * size_of::<Option<Arc<str>>>()
        + tuple
            .scopes
            .iter()
            .flatten()
            .map(|scope| scope.len())
            .sum::<usize>()
        + tuple.contributors.capacity() * size_of::<Vec<RelationalViolationRow>>()
        + contributors_bytes(&tuple.contributors)
        + tuple.may_reasons.capacity() * size_of::<CertaintyReason>()
}

fn scoped_heap_bytes(value: &Option<RowScalar>, scope: Option<&Arc<str>>) -> usize {
    value.as_ref().map_or(0, scalar_heap_bytes) + scope.map_or(0, |scope| scope.len())
}

fn join_key_bytes(key: &[ScopedValue]) -> usize {
    size_of_val(key)
        + key
            .iter()
            .map(|(value, scope)| scoped_heap_bytes(value, scope.as_ref()))
            .sum::<usize>()
}

fn tuple_value_scope(tuple: &EvalTuple, index: usize, same_file: bool) -> Option<&Arc<str>> {
    tuple.scopes[index]
        .as_ref()
        .filter(|_| same_file && tuple.values[index].is_some())
}

fn scoped_value(tuple: &EvalTuple, index: usize, same_file: bool) -> ScopedValue {
    (
        tuple.values[index].clone(),
        tuple_value_scope(tuple, index, same_file).cloned(),
    )
}

#[derive(Debug, Clone, Copy, Default)]
struct UnknownInputEvidence {
    present: bool,
}

#[cfg(test)]
pub(super) fn unknown_input_marker_size() -> usize {
    std::mem::size_of::<UnknownInputEvidence>()
}

impl UnknownInputEvidence {
    fn push(&mut self) {
        self.present = true;
    }

    fn extend(&mut self, other: &Self) {
        self.present |= other.present;
    }

    const fn is_empty(&self) -> bool {
        !self.present
    }
}

/// Evaluate a validated plan over already executed row sets.
pub fn evaluate_plan_ir(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    cancellation: Option<&CancellationToken>,
) -> EvalResult<RelationalAssertionEvaluation> {
    evaluate_plan_ir_with_budget_and_file_inputs(
        plan,
        inputs,
        cancellation,
        ExecutionMemoryBudget::unlimited(),
        None,
    )
}

#[cfg(test)]
pub(crate) fn evaluate_plan_ir_with_file_inputs(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    cancellation: Option<&CancellationToken>,
    file_inputs: Option<&HashMap<&str, FilePartitionedInput<'_>>>,
) -> EvalResult<RelationalAssertionEvaluation> {
    evaluate_plan_ir_with_budget_and_file_inputs(
        plan,
        inputs,
        cancellation,
        ExecutionMemoryBudget::unlimited(),
        file_inputs,
    )
}

pub(crate) fn evaluate_plan_ir_with_budget(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
) -> EvalResult<RelationalAssertionEvaluation> {
    evaluate_plan_ir_with_budget_and_file_inputs(plan, inputs, cancellation, memory_budget, None)
}

pub(crate) fn evaluate_plan_ir_with_budget_and_file_inputs(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    file_inputs: Option<&HashMap<&str, FilePartitionedInput<'_>>>,
) -> EvalResult<RelationalAssertionEvaluation> {
    evaluate_plan_ir_with_owner_inputs(plan, inputs, cancellation, memory_budget, file_inputs, None)
}

pub(crate) fn evaluate_plan_ir_with_owner_inputs(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    file_inputs: Option<&HashMap<&str, FilePartitionedInput<'_>>>,
    owner_proof: Option<&OwnerJoinProof>,
) -> EvalResult<RelationalAssertionEvaluation> {
    // A syntactically eligible plan alone is not evidence. With no certified
    // owner receipt, keep the original coverage transfer rules unchanged.
    let owner_proof = owner_proof.filter(|_| {
        file_inputs.is_some_and(|inputs| inputs.values().any(|input| input.owner_gaps.is_some()))
    });
    let mut state = EvalState {
        memory_budget,
        limits: plan.limits,
        comparisons: 0,
        limit_exceeded: false,
        relation_wide_limit_exceeded: false,
        memory_budget_refused: false,
        work: RelationalEvaluationWork::default(),
        cancellation,
        file_inputs,
        owner_proof,
    };
    match evaluate_plan(plan, inputs, &mut state) {
        Err(RelationalAssertionEvaluationError::Cancelled) => {
            let mut obligations = Obligations::default();
            for assertion in &plan.assertions {
                obligations.push(RelationalObligation::new(
                    assertion.id.clone(),
                    RelationalObligationKind::AbsenceRequiresExhaustiveCoverage,
                    assertion.group.clone(),
                    Vec::new(),
                    CoveragePartition::query_scope(),
                    vec![PolicyIncompleteReason::Cancelled],
                ));
            }
            Ok(RelationalAssertionEvaluation {
                violations: Vec::new(),
                unmet_obligations: obligations.retained,
                vacuous_assertions: Vec::new(),
                obligations_truncated: obligations.truncated,
                omitted_obligations_lower_bound: obligations.omitted,
                exhaustive: false,
                incomplete_reasons: vec![PolicyIncompleteReason::Cancelled],
                limit_exceeded: state.limit_exceeded,
                memory_budget_refused: state.memory_budget_refused,
                work: state.work,
            })
        }
        result => result,
    }
}

fn evaluate_plan(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    state: &mut EvalState<'_>,
) -> EvalResult<RelationalAssertionEvaluation> {
    state.check_cancelled()?;
    let inputs_by_binding = inputs
        .iter()
        .map(|input| (input.binding.as_str(), input))
        .collect::<HashMap<_, _>>();
    let referenced = referenced_columns(plan);
    let needed = plan.needed_relations();
    let binding_order = binding_declaration_order(plan);

    let mut evaluated_reasons = BTreeSet::new();
    let mut evaluated_exhaustively = true;
    let mut last_use = (0..plan.relations.len()).collect::<Vec<_>>();
    for relation in &plan.relations {
        if needed.contains(&relation.id) {
            for input in relation.op.inputs() {
                last_use[input.index()] = relation.id.index();
            }
        }
    }
    for assertion in &plan.assertions {
        last_use[assertion.relation.index()] = plan.relations.len();
    }

    let mut relations: Vec<Option<EvalRelation>> = Vec::with_capacity(plan.relations.len());
    for relation in &plan.relations {
        if !needed.contains(&relation.id) {
            relations.push(None);
            continue;
        }
        state.check_cancelled()?;
        let evaluated = evaluate_relation(
            plan,
            relation.id,
            &relations,
            &inputs_by_binding,
            &referenced,
            &binding_order,
            state,
        )?;
        state.work.materialized_rows = state
            .work
            .materialized_rows
            .saturating_add(u64::try_from(evaluated.tuples.len()).unwrap_or(u64::MAX));
        evaluated_reasons.extend(evaluated.coverage.incomplete_reasons());
        evaluated_exhaustively &= evaluated.coverage.is_exhaustive();
        for input in relation.op.inputs() {
            if last_use[input.index()] == relation.id.index() {
                relations[input.index()] = None;
            }
        }
        relations.push((last_use[relation.id.index()] != relation.id.index()).then_some(evaluated));
    }

    let mut violations = Vec::new();
    let mut obligations = Obligations::default();
    let mut vacuous_assertions = Vec::new();
    for assertion in &plan.assertions {
        state.check_cancelled()?;
        let Some(Some(relation)) = relations.get(assertion.relation.index()) else {
            return Err(RelationalAssertionEvaluationError::MissingAggregate {
                group: assertion.group.as_str().to_string(),
                aggregate: assertion.aggregate.as_str().to_string(),
            });
        };
        let IrRelationOp::Group { by, aggregates, .. } = &plan
            .relation(assertion.relation)
            .expect("a validated assertion reads a relation of its own plan")
            .op
        else {
            return Err(RelationalAssertionEvaluationError::MissingAggregate {
                group: assertion.group.as_str().to_string(),
                aggregate: assertion.aggregate.as_str().to_string(),
            });
        };
        let key_width = by.len();
        let Some(value_index) = relation.index_of(&assertion.column) else {
            return Err(RelationalAssertionEvaluationError::MissingAggregate {
                group: assertion.group.as_str().to_string(),
                aggregate: assertion.aggregate.as_str().to_string(),
            });
        };

        if relation.tuples.is_empty() {
            if relation.coverage.is_exhaustive() {
                // Every row that exists was read and there was no group among
                // them, so the assertion is satisfied vacuously rather than
                // proven. The verdict stands; the run says so.
                vacuous_assertions.push(VacuousAssertion {
                    assertion: assertion.id.clone(),
                    group: assertion.group.clone(),
                });
            } else {
                // No group was observed at all, so the assertion's clean
                // verdict is a claim about rows nobody read.
                obligations.push(RelationalObligation::new(
                    assertion.id.clone(),
                    RelationalObligationKind::AbsenceRequiresExhaustiveCoverage,
                    assertion.group.clone(),
                    Vec::new(),
                    relation
                        .coverage
                        .partition()
                        .clone()
                        .union(relation.witness_partition.clone()),
                    relation.coverage.incomplete_reasons(),
                ));
            }
        }

        let aggregate_index = value_index.checked_sub(key_width);
        for (tuple_index, tuple) in relation.tuples.iter().enumerate() {
            state.check_cancelled()?;
            state.work.assertion_checks = state.work.assertion_checks.saturating_add(1);
            let key = tuple.values[..key_width].to_vec();
            let Some(RowScalar::Integer(actual)) = tuple.values.get(value_index).cloned().flatten()
            else {
                return Err(RelationalAssertionEvaluationError::MissingAggregate {
                    group: assertion.group.as_str().to_string(),
                    aggregate: assertion.aggregate.as_str().to_string(),
                });
            };
            let bounded = u32::try_from(actual).unwrap_or(u32::MAX);
            let satisfied = assertion.cardinality.satisfied_by(bounded);
            let witnessed = tuple.witness_sound;
            let row_file = tuple.row_file.as_deref();
            let file_coverage = relation
                .file_partitioned
                .as_ref()
                .and_then(|partitioned| partitioned.file_coverage.as_ref());
            let exhaustive = if let Some(owner_exhaustive) = tuple.owner_exhaustive {
                owner_exhaustive
                    && !state.relation_wide_limit_exceeded
                    && !state.memory_budget_refused
            } else {
                file_coverage.map_or_else(
                    || relation.coverage.is_exhaustive(),
                    |coverage| coverage.file_is_exhaustive(row_file),
                )
            };

            if let Some(kind) =
                verdict_obligation(assertion, aggregates, witnessed, exhaustive, bounded)
            {
                // The partition travels with the evidence that blocked the
                // verdict: an anti join blocked by its right relation reports
                // that side's solve, not the left side this relation's own
                // coverage names.
                let (witness_reasons, witness_partition) = if relation.file_partitioned.is_some() {
                    tuple.witness_gap.as_ref().map_or_else(
                        || (Vec::new(), CoveragePartition::query_scope()),
                        |gap| (gap.incomplete_reasons(), gap.partition().clone()),
                    )
                } else {
                    (
                        relation.witness_reasons.clone(),
                        relation.witness_partition.clone(),
                    )
                };
                let (reasons, partition) = match kind {
                    RelationalObligationKind::VerdictRequiresWitnessedRows => {
                        (witness_reasons, witness_partition)
                    }
                    RelationalObligationKind::AbsenceRequiresExhaustiveCoverage => {
                        let file_coverage = if tuple.owner_exhaustive.is_some() {
                            None
                        } else {
                            file_coverage.map(|coverage| coverage.effective_for_file(row_file))
                        };
                        let coverage = file_coverage.as_ref().unwrap_or(&relation.coverage);
                        let mut reasons = coverage.incomplete_reasons();
                        reasons.extend(witness_reasons);
                        (
                            reasons,
                            coverage.partition().clone().union(witness_partition),
                        )
                    }
                };
                obligations.push(RelationalObligation::new(
                    assertion.id.clone(),
                    kind,
                    assertion.group.clone(),
                    key,
                    partition,
                    reasons,
                ));
                continue;
            }
            if satisfied {
                continue;
            }
            let representatives = aggregate_index
                .and_then(|index| {
                    relation
                        .aggregate_contributors
                        .as_ref()?
                        .get(tuple_index)?
                        .get(index)
                })
                .cloned()
                .unwrap_or_else(|| tuple.contributors.clone());
            violations.push(RelationalAssertionViolation {
                assertion: assertion.id.clone(),
                group: assertion.group.clone(),
                key,
                actual,
                certainty: if tuple.may_reasons.is_empty() {
                    FindingCertainty::Definite
                } else {
                    FindingCertainty::Possible {
                        reasons: tuple.may_reasons.clone(),
                    }
                },
                representatives,
            });
        }
    }

    state.check_cancelled()?;
    let exhaustive = inputs.iter().all(|input| input.coverage.is_exhaustive())
        && evaluated_exhaustively
        && !state.limit_exceeded
        && !state.memory_budget_refused;
    let mut incomplete_reasons = inputs
        .iter()
        .flat_map(|input| input.coverage.incomplete_reasons())
        .chain(evaluated_reasons)
        .collect::<Vec<_>>();
    if state.limit_exceeded {
        incomplete_reasons.push(PolicyIncompleteReason::PipelineRowBudget);
    }
    if state.memory_budget_refused {
        incomplete_reasons.push(PolicyIncompleteReason::ExecutionMemoryBudget);
    }
    incomplete_reasons.sort();
    incomplete_reasons.dedup();
    Ok(RelationalAssertionEvaluation {
        incomplete_reasons,
        violations,
        unmet_obligations: obligations.retained,
        vacuous_assertions,
        obligations_truncated: obligations.truncated,
        omitted_obligations_lower_bound: obligations.omitted,
        exhaustive,
        limit_exceeded: state.limit_exceeded,
        memory_budget_refused: state.memory_budget_refused,
        work: state.work,
    })
}

/// The proof requirement is shared by ordinary assertion evaluation and
/// candidate replay; neither adapter invents its own absence verdict rules.
fn verdict_obligation(
    assertion: &super::ir::IrAssertion,
    aggregates: &[IrAggregate],
    witnessed: bool,
    exhaustive: bool,
    actual: u32,
) -> Option<RelationalObligationKind> {
    let requires_exhaustive_fold = aggregates.iter().any(|aggregate| {
        aggregate.output == assertion.column
            && matches!(
                aggregate.op,
                IrAggregateOp::SetEqual
                    | IrAggregateOp::Subset
                    | IrAggregateOp::OrderedEqual
                    | IrAggregateOp::Min
                    | IrAggregateOp::All
            )
    });
    if requires_exhaustive_fold && (!exhaustive || !witnessed) {
        return Some(RelationalObligationKind::AbsenceRequiresExhaustiveCoverage);
    }
    if !witnessed {
        return Some(RelationalObligationKind::VerdictRequiresWitnessedRows);
    }
    let absence = if assertion.cardinality.satisfied_by(actual) {
        states_upper_bound(assertion.cardinality)
    } else {
        !exceeds_upper_bound(assertion.cardinality, actual)
    };
    if absence && !exhaustive {
        Some(RelationalObligationKind::AbsenceRequiresExhaustiveCoverage)
    } else {
        None
    }
}

/// Whether a clean cardinality verdict needs an absence proof.
const fn states_upper_bound(cardinality: AssertCardinality) -> bool {
    matches!(
        cardinality,
        AssertCardinality::AtMost(_) | AssertCardinality::Exactly(_)
    )
}

/// Whether an unsatisfied cardinality was unsatisfied by having too many rows,
/// which is positive evidence rather than an absence claim.
const fn exceeds_upper_bound(cardinality: AssertCardinality, actual: u32) -> bool {
    match cardinality {
        AssertCardinality::AtMost(bound) | AssertCardinality::Exactly(bound) => actual > bound,
        AssertCardinality::AtLeast(_) => false,
    }
}

#[derive(Debug, Default)]
struct Obligations {
    retained: Vec<RelationalObligation>,
    truncated: bool,
    omitted: u64,
}

impl Obligations {
    fn push(&mut self, obligation: RelationalObligation) {
        if self.retained.len() == MAX_RETAINED_RELATIONAL_OBLIGATIONS {
            self.truncated = true;
            self.omitted = self.omitted.saturating_add(1);
            return;
        }
        self.retained.push(obligation);
    }
}

struct EvalState<'a> {
    memory_budget: Arc<ExecutionMemoryBudget>,
    cancellation: Option<&'a CancellationToken>,
    limits: super::ir::IrLimits,
    comparisons: usize,
    limit_exceeded: bool,
    /// A cut that may have omitted rows from more than one group. A group's
    /// own value cap sets only `limit_exceeded` and its `rows.truncated` bit.
    relation_wide_limit_exceeded: bool,
    memory_budget_refused: bool,
    work: RelationalEvaluationWork,
    file_inputs: Option<&'a HashMap<&'a str, FilePartitionedInput<'a>>>,
    owner_proof: Option<&'a OwnerJoinProof>,
}

impl EvalState<'_> {
    fn owner_source_exhaustive(
        &self,
        binding: &str,
        coverage: &RelationCoverage,
        owner: Option<&str>,
    ) -> bool {
        if self.relation_wide_limit_exceeded || self.memory_budget_refused {
            return false;
        }
        coverage.is_exhaustive()
            || owner.is_some_and(|owner| {
                self.file_inputs
                    .and_then(|inputs| inputs.get(binding))
                    .and_then(|input| input.owner_gaps)
                    .is_some_and(|gaps| !gaps.contains(owner))
            })
    }

    fn check_cancelled(&self) -> EvalResult<()> {
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Err(RelationalAssertionEvaluationError::Cancelled);
        }
        Ok(())
    }

    fn truncate_relation_for_memory(
        &mut self,
        coverage: RelationCoverage,
        file_partitioned: &mut Option<FilePartitionedEvalState>,
    ) -> RelationCoverage {
        self.memory_budget_refused = true;
        brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
        if let Some(coverage) = file_partitioned
            .as_mut()
            .and_then(|p| p.file_coverage.as_mut())
        {
            coverage.restrict(None, RelationCoverage::memory_budget());
        }
        coverage.meet(RelationCoverage::memory_budget())
    }

    /// Record that a bound truncated a relation, and degrade its coverage.
    fn truncate(&mut self, coverage: RelationCoverage) -> RelationCoverage {
        self.limit_exceeded = true;
        self.relation_wide_limit_exceeded = true;
        coverage.meet(RelationCoverage::row_budget())
    }

    fn truncate_relation(
        &mut self,
        coverage: RelationCoverage,
        file_partitioned: &mut Option<FilePartitionedEvalState>,
    ) -> RelationCoverage {
        if let Some(coverage) = file_partitioned
            .as_mut()
            .and_then(|partitioned| partitioned.file_coverage.as_mut())
        {
            coverage.restrict(None, RelationCoverage::row_budget());
        }
        self.truncate(coverage)
    }
}

/// Every column any operator or assertion reads.
///
/// A projection's source column is included as well as its output, because the
/// output cannot be produced without it.
pub(super) fn referenced_columns(plan: &RelationalPlanIr) -> BTreeSet<IrColumn> {
    let mut columns = BTreeSet::new();
    let predicate_columns = |columns: &mut BTreeSet<IrColumn>, predicates: &[IrPredicate]| {
        for predicate in predicates {
            match predicate {
                IrPredicate::Compare { left, right, .. } => {
                    columns.insert(left.clone());
                    if let IrOperand::Column(right) = right {
                        columns.insert(right.clone());
                    }
                }
                IrPredicate::IsNull { column, .. }
                | IrPredicate::InSet { column, .. }
                | IrPredicate::ResolvedIdentitySet { column, .. } => {
                    columns.insert(column.clone());
                }
            }
        }
    };
    for relation in &plan.relations {
        match &relation.op {
            IrRelationOp::Source { .. } => {}
            IrRelationOp::Project { columns: list, .. } => {
                for projection in list {
                    columns.insert(projection.source.clone());
                    columns.insert(projection.output.clone());
                }
            }
            IrRelationOp::Filter { predicates, .. } => {
                predicate_columns(&mut columns, predicates);
            }
            IrRelationOp::Join { on, .. } => {
                for key in on {
                    columns.insert(key.left.clone());
                    columns.insert(key.right.clone());
                }
            }
            IrRelationOp::Group { by, aggregates, .. } => {
                columns.extend(by.iter().cloned());
                for aggregate in aggregates {
                    columns.insert(aggregate.output.clone());
                    if let Some(value) = &aggregate.value {
                        columns.insert(value.clone());
                    }
                    if let Some((left, right)) = &aggregate.sets {
                        columns.insert(left.clone());
                        columns.insert(right.clone());
                    }
                    if let Some(sequences) = &aggregate.sequences {
                        for sequence in [&sequences.left, &sequences.right] {
                            columns.insert(sequence.position.clone());
                            columns.insert(sequence.value.clone());
                        }
                    }
                    predicate_columns(&mut columns, &aggregate.predicates);
                }
            }
        }
    }
    for assertion in &plan.assertions {
        columns.insert(assertion.column.clone());
    }
    columns
}

/// The order bindings were declared in, which is the order a violation lists
/// its contributing rows in.
fn binding_declaration_order(plan: &RelationalPlanIr) -> HashMap<String, usize> {
    let mut order = HashMap::new();
    for relation in &plan.relations {
        if let IrRelationOp::Source { binding, .. } = &relation.op {
            let next = order.len();
            order.entry(binding.as_str().to_string()).or_insert(next);
        }
    }
    order
}

#[allow(clippy::too_many_arguments)]
fn evaluate_relation(
    plan: &RelationalPlanIr,
    id: IrRelationId,
    evaluated: &[Option<EvalRelation>],
    inputs: &HashMap<&str, &RelationalInput<'_>>,
    referenced: &BTreeSet<IrColumn>,
    binding_order: &HashMap<String, usize>,
    state: &mut EvalState<'_>,
) -> EvalResult<EvalRelation> {
    let relation = plan
        .relation(id)
        .expect("relations are evaluated by their own id");
    let input_relation = |input: IrRelationId| -> EvalResult<&EvalRelation> {
        evaluated
            .get(input.index())
            .and_then(Option::as_ref)
            .ok_or_else(|| RelationalAssertionEvaluationError::DisconnectedJoin {
                binding: plan
                    .relation(input)
                    .map(|relation| relation.name.clone())
                    .unwrap_or_default(),
            })
    };

    match &relation.op {
        IrRelationOp::Source { binding, .. } => load_rows(
            plan,
            id,
            binding,
            state.limits.max_source_rows,
            RelationCoverage::exhaustive(),
            Vec::new(),
            CoveragePartition::query_scope(),
            UnknownInputEvidence::default(),
            inputs,
            referenced,
            state,
        ),
        IrRelationOp::Project { input, columns } => {
            let source = input_relation(*input)?;
            let layout = columns
                .iter()
                .filter(|projection| referenced.contains(&projection.output))
                .map(|projection| projection.output.clone())
                .collect::<Vec<_>>();
            let sources = columns
                .iter()
                .filter(|projection| referenced.contains(&projection.output))
                .map(|projection| {
                    source.index_of(&projection.source).ok_or_else(|| {
                        RelationalAssertionEvaluationError::MissingTupleBinding {
                            binding: projection.source.qualifier.clone(),
                        }
                    })
                })
                .collect::<EvalResult<Vec<_>>>()?;
            let mut reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
            let mut coverage = source.coverage.clone();
            let mut file_partitioned = source.file_partitioned.clone();
            let mut tuples = Vec::new();
            for tuple in &source.tuples {
                state.check_cancelled()?;
                let projected = EvalTuple {
                    row_file: tuple.row_file.clone(),
                    values: sources
                        .iter()
                        .map(|index| tuple.values[*index].clone())
                        .collect(),
                    scopes: sources
                        .iter()
                        .map(|index| tuple.scopes[*index].clone())
                        .collect(),
                    contributors: tuple.contributors.clone(),
                    witness_sound: tuple.witness_sound,
                    witness_gap: tuple.witness_gap.clone(),
                    may_reasons: tuple.may_reasons.clone(),
                    owner_exhaustive: tuple.owner_exhaustive,
                };
                if reservation.reserve(eval_tuple_bytes(&projected)).is_err() {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break;
                }
                tuples.push(projected);
            }
            let scoped = sources.iter().map(|index| source.scoped[*index]).collect();
            Ok(EvalRelation {
                layout,
                scoped,
                tuples,
                coverage,
                witness_reasons: source.witness_reasons.clone(),
                witness_partition: source.witness_partition.clone(),
                unknown_inputs: source.unknown_inputs,
                file_partitioned,
                _memory_reservation: reservation,
                aggregate_contributors: None,
            })
        }
        IrRelationOp::Filter { input, predicates } => {
            let source = input_relation(*input)?;
            let schema = &plan
                .relation(*input)
                .expect("validated filter input")
                .schema;
            let has_site_comparison = predicates
                .iter()
                .any(|predicate| predicate_reads_site(schema, predicate));
            let mut reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
            let mut coverage = source.coverage.clone();
            let mut file_partitioned = source.file_partitioned.clone();
            let mut unknown_inputs = source.unknown_inputs;
            let mut witness_reasons = source.witness_reasons.clone();
            let mut witness_partition = source.witness_partition.clone();
            let grouped_incomplete = !source.coverage.is_exhaustive()
                && matches!(
                    plan.relation(*input).expect("validated filter input").op,
                    IrRelationOp::Group { .. }
                );
            if grouped_incomplete {
                witness_reasons.extend(source.coverage.incomplete_reasons());
                witness_reasons.sort();
                witness_reasons.dedup();
                witness_partition = witness_partition.union(source.coverage.partition().clone());
            }
            let mut tuples = Vec::new();
            for tuple in &source.tuples {
                state.check_cancelled()?;
                let mut missing = false;
                let mut matches = true;
                if has_site_comparison {
                    for predicate in predicates {
                        if predicate_has_missing_site(schema, source, tuple, predicate) {
                            missing = true;
                        } else if !predicates_match(source, tuple, std::slice::from_ref(predicate))?
                        {
                            matches = false;
                            break;
                        }
                    }
                } else {
                    matches = predicates_match(source, tuple, predicates)?;
                }
                if matches && missing {
                    unknown_inputs.push();
                    coverage = coverage.meet(field_unavailable_coverage());
                    if let Some(partitioned) = &mut file_partitioned {
                        partitioned.record_unknown(tuple.row_file.clone());
                    }
                } else if matches {
                    if reservation.reserve(eval_tuple_bytes(tuple)).is_err() {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break;
                    }
                    let mut tuple = tuple.clone();
                    tuple.witness_sound &= !grouped_incomplete;
                    tuples.push(tuple);
                }
            }
            Ok(EvalRelation {
                layout: source.layout.clone(),
                scoped: source.scoped.clone(),
                tuples,
                coverage,
                witness_reasons,
                witness_partition,
                unknown_inputs,
                file_partitioned,
                _memory_reservation: reservation,
                aggregate_contributors: None,
            })
        }
        IrRelationOp::Join {
            left,
            right,
            kind,
            on,
        } => evaluate_join(
            plan,
            input_relation(*left)?,
            input_relation(*right)?,
            id,
            *kind,
            on,
            state,
        ),
        IrRelationOp::Group {
            input,
            by,
            aggregates,
        } => evaluate_group(
            plan,
            input_relation(*input)?,
            id,
            by,
            aggregates,
            binding_order,
            inputs,
            state,
        ),
    }
}

/// Materialize one binding's executed rows, bounded by the operator's limit.
#[allow(clippy::too_many_arguments)]
fn load_rows(
    plan: &RelationalPlanIr,
    id: IrRelationId,
    binding: &RowBindingName,
    max_rows: usize,
    inherited: RelationCoverage,
    witness_reasons: Vec<PolicyIncompleteReason>,
    witness_partition: CoveragePartition,
    mut unknown_inputs: UnknownInputEvidence,
    inputs: &HashMap<&str, &RelationalInput<'_>>,
    referenced: &BTreeSet<IrColumn>,
    state: &mut EvalState<'_>,
) -> EvalResult<EvalRelation> {
    let Some(input) = inputs.get(binding.as_str()) else {
        return Err(RelationalAssertionEvaluationError::MissingInput {
            binding: binding.as_str().to_string(),
        });
    };
    let relation = plan
        .relation(id)
        .expect("relations are evaluated by their own id");
    let schema = &relation.schema;
    let IrRelationOp::Source {
        undecided_selections,
        ..
    } = &relation.op
    else {
        unreachable!("rows load only into binding sources")
    };
    let (layout, scoped): (Vec<_>, Vec<_>) = schema
        .fields()
        .iter()
        .filter(|field| referenced.contains(&field.column))
        .map(|field| (field.column.clone(), field.row_file_scoped))
        .unzip();

    let mut coverage = inherited.meet(input.coverage.clone());
    let file_input = state.file_inputs.map(|inputs| &inputs[binding.as_str()]);
    let mut file_partitioned =
        file_input.map(|input| FilePartitionedEvalState::new(input.coverage.clone()));
    let count = input.rows.len().min(max_rows);
    if count < input.rows.len() {
        coverage = state.truncate_relation(coverage, &mut file_partitioned);
    }
    let mut reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut tuples = Vec::new();
    for (row, item) in input.rows[..count].iter().enumerate() {
        state.check_cancelled()?;
        state.work.input_rows = state.work.input_rows.saturating_add(1);
        let row_file = file_input
            .and_then(|input| input.evidence.get(row))
            .and_then(|evidence| row_file(item, evidence));
        let mut values = Vec::with_capacity(layout.len());
        let mut unavailable = false;
        for column in &layout {
            match row_field(item, binding, &column.name) {
                Ok(value) => values.push(value),
                Err(RelationalAssertionEvaluationError::RowFieldUnavailable { .. }) => {
                    unknown_inputs.push();
                    if let Some(partitioned) = &mut file_partitioned {
                        partitioned.record_unknown(row_file.clone());
                    }
                    unavailable = true;
                    break;
                }
                Err(error) => return Err(error),
            }
        }
        if unavailable {
            continue;
        }
        let path: Arc<str> = Arc::from(&*item.path);
        let scopes = scoped
            .iter()
            .zip(&values)
            .map(|(&scoped, value)| (scoped && value.is_some()).then(|| Arc::clone(&path)))
            .collect();
        let tuple = EvalTuple {
            row_file,
            values,
            scopes,
            contributors: vec![vec![RelationalViolationRow {
                binding: binding.clone(),
                row,
            }]],
            witness_sound: true,
            witness_gap: None,
            may_reasons: row_may_reasons(item, undecided_selections),
            owner_exhaustive: None,
        };
        if reservation.reserve(eval_tuple_bytes(&tuple)).is_err() {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break;
        }
        tuples.push(tuple);
    }
    if !unknown_inputs.is_empty() {
        coverage = coverage.meet(field_unavailable_coverage());
    }
    Ok(EvalRelation {
        layout,
        scoped,
        tuples,
        coverage,
        witness_reasons,
        witness_partition,
        unknown_inputs,
        file_partitioned,
        _memory_reservation: reservation,
        aggregate_contributors: None,
    })
}

fn evaluate_join(
    plan: &RelationalPlanIr,
    left: &EvalRelation,
    right: &EvalRelation,
    relation_id: IrRelationId,
    kind: IrJoinKind,
    on: &[super::ir::IrEquiKey],
    state: &mut EvalState<'_>,
) -> EvalResult<EvalRelation> {
    let IrRelationOp::Join {
        left: left_id,
        right: right_id,
        ..
    } = &plan.relation(relation_id).expect("validated join").op
    else {
        unreachable!()
    };
    let left_schema = &plan
        .relation(*left_id)
        .expect("validated left input")
        .schema;
    let right_schema = &plan
        .relation(*right_id)
        .expect("validated right input")
        .schema;
    let keys = on
        .iter()
        .map(|key| {
            let left_index = left.index_of(&key.left).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: key.left.qualifier.clone(),
                }
            })?;
            let right_index = right.index_of(&key.right).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: key.right.qualifier.clone(),
                }
            })?;
            // Two row-file-scoped ids are equal only within one file.
            let same_file = left.scoped[left_index] && right.scoped[right_index];
            let left_site = left_schema
                .field(&key.left)
                .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue);
            let right_site = right_schema
                .field(&key.right)
                .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue);
            Ok((left_index, right_index, same_file, left_site, right_site))
        })
        .collect::<EvalResult<Vec<_>>>()?;
    let mut unknown_inputs = left.unknown_inputs;
    unknown_inputs.extend(&right.unknown_inputs);
    let left_missing = |tuple: &EvalTuple| {
        keys.iter()
            .any(|&(index, _, _, site, _)| site && tuple.values[index].is_none())
    };
    let right_missing = |tuple: &EvalTuple| {
        keys.iter()
            .any(|&(_, index, _, _, site)| site && tuple.values[index].is_none())
    };
    let left_has_site = keys.iter().any(|&(_, _, _, site, _)| site);
    let right_has_site = keys.iter().any(|&(_, _, _, _, site)| site);
    let left_has_missing = left_has_site && left.tuples.iter().any(left_missing);
    let right_has_missing = right_has_site && right.tuples.iter().any(right_missing);
    if left_has_missing || right_has_missing {
        unknown_inputs.push();
    }
    let left_coverage = if left_has_missing {
        left.coverage.clone().meet(field_unavailable_coverage())
    } else {
        left.coverage.clone()
    };
    let right_coverage = if right_has_missing {
        right.coverage.clone().meet(field_unavailable_coverage())
    } else {
        right.coverage.clone()
    };
    let mut right_unknown = right.unknown_inputs;
    if right_has_missing {
        right_unknown.push();
    }
    let mut right_partitioned = right.file_partitioned.clone();
    if right_has_missing && let Some(partitioned) = &mut right_partitioned {
        partitioned.record_unknown(None);
    }
    let mut left_partitioned = left.file_partitioned.clone();
    if left_has_missing && let Some(partitioned) = &mut left_partitioned {
        for tuple in left.tuples.iter().filter(|tuple| left_missing(tuple)) {
            partitioned.record_unknown(tuple.row_file.clone());
        }
    }
    let mut file_partitioned = left_partitioned
        .zip(right_partitioned.as_ref())
        .map(|(left, right)| left.join(right, kind));

    // Anti joins and unmatched left-join rows are present because nothing
    // matched them. That is only a fact about the world when the right relation
    // held every row that exists.
    let right_is_exhaustive = right_coverage.is_exhaustive();
    let mut witness_reasons = left.witness_reasons.clone();
    let mut witness_partition = left.witness_partition.clone();
    match kind {
        IrJoinKind::Left => {
            witness_reasons.extend(right.witness_reasons.iter().copied());
            witness_partition = witness_partition.union(right.witness_partition.clone());
            if !right_is_exhaustive {
                witness_reasons.extend(right_coverage.incomplete_reasons());
                witness_partition = witness_partition.union(right_coverage.partition().clone());
            }
        }
        IrJoinKind::Anti if !right_is_exhaustive => {
            witness_reasons.extend(right_coverage.incomplete_reasons());
            witness_partition = witness_partition.union(right_coverage.partition().clone());
        }
        _ => {
            witness_reasons.extend(right.witness_reasons.iter().copied());
            witness_partition = witness_partition.union(right.witness_partition.clone());
        }
    }
    witness_reasons.sort();
    witness_reasons.dedup();

    let mut coverage = match kind {
        IrJoinKind::Inner | IrJoinKind::Left | IrJoinKind::Semi => {
            left_coverage.clone().meet(right_coverage.clone())
        }
        // Missing right rows can remove a retained anti-join row, which the
        // witness rule handles. Coverage of the left bounds what is omitted.
        IrJoinKind::Anti => left_coverage.clone(),
    };

    let (layout, scoped) = match kind {
        IrJoinKind::Inner | IrJoinKind::Left => {
            let mut layout = left.layout.clone();
            layout.extend(right.layout.iter().cloned());
            let mut scoped = left.scoped.clone();
            scoped.extend(right.scoped.iter().copied());
            (layout, scoped)
        }
        IrJoinKind::Semi | IrJoinKind::Anti => (left.layout.clone(), left.scoped.clone()),
    };
    // Equality keys are typed values, so a composite key can be indexed
    // directly. Buckets append right tuples in relation order; the map itself
    // is never iterated, which keeps output order independent of hash seeding.
    let mut index_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut right_index: HashMap<Vec<ScopedValue>, Vec<&EvalTuple>> = HashMap::new();
    for right_tuple in &right.tuples {
        state.check_cancelled()?;
        if right_has_site && right_missing(right_tuple) {
            continue;
        }
        let key = keys
            .iter()
            .map(|&(_, right_index, same_file, _, _)| {
                scoped_value(right_tuple, right_index, same_file)
            })
            .collect::<Vec<_>>();
        let entry = right_index.entry(key);
        let entry_bytes = match &entry {
            Entry::Occupied(_) => 0,
            Entry::Vacant(entry) => {
                join_key_bytes(entry.key()) + size_of::<(Vec<ScopedValue>, Vec<&EvalTuple>)>()
            }
        };
        if index_reservation
            .reserve(entry_bytes + size_of::<&EvalTuple>())
            .is_err()
        {
            // Absence against a partially indexed right side is not evidence.
            let coverage = state.truncate_relation_for_memory(
                left_coverage.clone().meet(right_coverage.clone()),
                &mut file_partitioned,
            );
            return Ok(EvalRelation {
                layout,
                scoped,
                tuples: Vec::new(),
                coverage,
                witness_reasons,
                witness_partition,
                unknown_inputs,
                file_partitioned,
                _memory_reservation: MemoryReservation::empty(),
                aggregate_contributors: None,
            });
        }
        entry.or_default().push(right_tuple);
    }

    let mut joined_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut joined = Vec::new();
    'left: for tuple in &left.tuples {
        state.check_cancelled()?;
        if left_has_site && left_missing(tuple) {
            continue;
        }
        // This is a plan-wide one-unit-per-left-key-probe budget. The lookup
        // replaces the old per-pair comparison loop, while output remains
        // independently bounded by max_joined_rows below.
        state.comparisons = state.comparisons.saturating_add(1);
        state.work.join_key_probes = state.work.join_key_probes.saturating_add(1);
        if state.comparisons > state.limits.max_join_comparisons {
            coverage = state.truncate_relation(coverage, &mut file_partitioned);
            break;
        }

        let key = keys
            .iter()
            .map(|&(left_index, _, same_file, _, _)| scoped_value(tuple, left_index, same_file))
            .collect::<Vec<_>>();
        let matches = right_index.get(&key);
        let matched = matches.is_some();
        if let Some(matches) = matches
            && matches!(kind, IrJoinKind::Inner | IrJoinKind::Left)
        {
            for right_tuple in matches {
                state.check_cancelled()?;
                if joined.len() == state.limits.max_joined_rows {
                    coverage = state.truncate_relation(coverage, &mut file_partitioned);
                    break 'left;
                }
                let mut values = tuple.values.clone();
                values.extend(right_tuple.values.iter().cloned());
                let mut scopes = tuple.scopes.clone();
                scopes.extend(right_tuple.scopes.iter().cloned());
                let mut rows = tuple.contributors.first().cloned().unwrap_or_default();
                rows.extend(
                    right_tuple
                        .contributors
                        .first()
                        .cloned()
                        .unwrap_or_default(),
                );
                let joined_tuple = EvalTuple {
                    row_file: (tuple.row_file == right_tuple.row_file)
                        .then(|| tuple.row_file.clone())
                        .flatten(),
                    values,
                    scopes,
                    contributors: vec![rows],
                    witness_sound: tuple.witness_sound && right_tuple.witness_sound,
                    witness_gap: meet_witness_gap(
                        tuple.witness_gap.clone(),
                        right_tuple.witness_gap.clone(),
                    ),
                    may_reasons: merge_may_reasons([tuple, *right_tuple]),
                    owner_exhaustive: None,
                };
                if joined_reservation
                    .reserve(eval_tuple_bytes(&joined_tuple))
                    .is_err()
                {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                }
                joined.push(joined_tuple);
            }
        }
        let retain = match kind {
            IrJoinKind::Inner => false,
            IrJoinKind::Left => !matched,
            IrJoinKind::Semi => matched,
            IrJoinKind::Anti => !matched,
        };
        if retain {
            if joined.len() == state.limits.max_joined_rows {
                coverage = state.truncate_relation(coverage, &mut file_partitioned);
                break;
            }
            let mut values = tuple.values.clone();
            let mut scopes = tuple.scopes.clone();
            if kind == IrJoinKind::Left {
                values.extend((0..right.layout.len()).map(|_| None));
                scopes.extend((0..right.layout.len()).map(|_| None));
            }
            let mut witness_sound = tuple.witness_sound;
            let mut witness_gap = tuple.witness_gap.clone();
            if matches!(kind, IrJoinKind::Anti | IrJoinKind::Left) {
                if let Some(proof) = state.owner_proof.filter(|proof| proof.join == relation_id) {
                    let owner = left.index_of(&proof.left_owner).and_then(|index| {
                        match &tuple.values[index] {
                            Some(RowScalar::StableId(owner)) => Some(owner.as_str()),
                            _ => None,
                        }
                    });
                    if !right_unknown.is_empty()
                        || !state.owner_source_exhaustive(
                            &proof.right_owner.qualifier,
                            &right_coverage,
                            owner,
                        )
                    {
                        witness_sound = false;
                        let mut gap = if right_unknown.is_empty() {
                            right_coverage.clone()
                        } else {
                            right_coverage.clone().meet(field_unavailable_coverage())
                        };
                        if state.relation_wide_limit_exceeded {
                            gap = gap.meet(RelationCoverage::row_budget());
                        }
                        if state.memory_budget_refused {
                            gap = gap.meet(RelationCoverage::memory_budget());
                        }
                        witness_gap = meet_witness_gap(witness_gap, Some(Arc::new(gap)));
                    }
                } else if let Some(coverage) = right_partitioned
                    .as_ref()
                    .and_then(|partitioned| partitioned.file_coverage.as_ref())
                {
                    let file = tuple.row_file.as_deref();
                    if !coverage.file_is_exhaustive(file) {
                        witness_sound = false;
                        witness_gap = meet_witness_gap(
                            witness_gap,
                            Some(Arc::new(coverage.effective_for_file(file))),
                        );
                    }
                } else {
                    witness_sound &= right_is_exhaustive;
                }
            }
            let joined_tuple = EvalTuple {
                row_file: tuple.row_file.clone(),
                values,
                scopes,
                contributors: tuple.contributors.clone(),
                may_reasons: if kind == IrJoinKind::Semi
                    && matches
                        .is_some_and(|rows| rows.iter().all(|row| !row.may_reasons.is_empty()))
                {
                    merge_may_reasons(
                        std::iter::once(tuple).chain(matches.into_iter().flatten().copied()),
                    )
                } else {
                    tuple.may_reasons.clone()
                },
                witness_sound,
                witness_gap,
                owner_exhaustive: None,
            };
            if joined_reservation
                .reserve(eval_tuple_bytes(&joined_tuple))
                .is_err()
            {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'left;
            }
            joined.push(joined_tuple);
        }
    }

    drop(right_index);
    drop(index_reservation);
    Ok(EvalRelation {
        layout,
        scoped,
        tuples: joined,
        coverage,
        witness_reasons,
        witness_partition,
        unknown_inputs,
        file_partitioned,
        _memory_reservation: joined_reservation,
        aggregate_contributors: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn evaluate_group(
    plan: &RelationalPlanIr,
    input: &EvalRelation,
    relation_id: IrRelationId,
    by: &[IrColumn],
    aggregates: &[IrAggregate],
    binding_order: &HashMap<String, usize>,
    inputs: &HashMap<&str, &RelationalInput<'_>>,
    state: &mut EvalState<'_>,
) -> EvalResult<EvalRelation> {
    let IrRelationOp::Group {
        input: input_id, ..
    } = &plan.relation(relation_id).expect("validated group").op
    else {
        unreachable!()
    };
    let schema = &plan
        .relation(*input_id)
        .expect("validated group input")
        .schema;
    let key_indices = by
        .iter()
        .map(|column| {
            input.index_of(column).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: column.qualifier.clone(),
                }
            })
        })
        .collect::<EvalResult<Vec<_>>>()?;
    let has_site_demands = by.iter().any(|column| column_is_site(schema, column))
        || aggregates.iter().any(|aggregate| {
            aggregate
                .value
                .iter()
                .chain(aggregate.sets.iter().flat_map(|(a, b)| [a, b]))
                .chain(aggregate.sequences.iter().flat_map(|sequence| {
                    [
                        &sequence.left.position,
                        &sequence.left.value,
                        &sequence.right.position,
                        &sequence.right.value,
                    ]
                }))
                .any(|column| column_is_site(schema, column))
                || aggregate
                    .predicates
                    .iter()
                    .any(|predicate| predicate_reads_site(schema, predicate))
        });

    let mut coverage = input.coverage.clone();
    let mut file_partitioned = input.file_partitioned.clone();
    let mut unknown_inputs = input.unknown_inputs;
    let mut witness_reasons = input.witness_reasons.clone();
    if !input.unknown_inputs.is_empty() {
        witness_reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
        witness_reasons.sort();
        witness_reasons.dedup();
    }
    // A row-file-scoped id names one entity per file, so two files' equal
    // values are two groups (#15052).
    let mut scratch_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut any_group_truncated = false;
    let grouped = 'build: {
        let mut grouped: HashMap<Vec<ScopedValue>, GroupRows<'_>> = HashMap::new();
        for tuple in &input.tuples {
            state.check_cancelled()?;
            let missing_key = has_site_demands
                && by
                    .iter()
                    .any(|column| column_has_missing_site(schema, input, tuple, column));
            let missing_fold = has_site_demands
                && aggregates.iter().any(|aggregate| {
                    aggregate
                        .value
                        .iter()
                        .chain(aggregate.sets.iter().flat_map(|(a, b)| [a, b]))
                        .chain(aggregate.sequences.iter().flat_map(|sequence| {
                            [
                                &sequence.left.position,
                                &sequence.left.value,
                                &sequence.right.position,
                                &sequence.right.value,
                            ]
                        }))
                        .any(|column| column_has_missing_site(schema, input, tuple, column))
                        || aggregate.predicates.iter().any(|predicate| {
                            predicate_has_missing_site(schema, input, tuple, predicate)
                        })
                });
            if missing_key || missing_fold {
                unknown_inputs.push();
                coverage = coverage.meet(field_unavailable_coverage());
                if let Some(partitioned) = &mut file_partitioned {
                    partitioned.record_unknown(tuple.row_file.clone());
                }
                continue;
            }
            let key_bytes = key_indices
                .iter()
                .map(|&index| {
                    size_of::<ScopedValue>()
                        + scoped_heap_bytes(
                            &tuple.values[index],
                            tuple_value_scope(tuple, index, input.scoped[index]),
                        )
                })
                .sum();
            if scratch_reservation.reserve(key_bytes).is_err() {
                break 'build None;
            }
            let key = key_indices
                .iter()
                .map(|&index| scoped_value(tuple, index, input.scoped[index]))
                .collect::<Vec<_>>();
            let group_limit_reached = grouped.len() == state.limits.max_groups;
            let rows = match grouped.entry(key) {
                Entry::Occupied(entry) => {
                    scratch_reservation.release(key_bytes);
                    entry.into_mut()
                }
                Entry::Vacant(entry) if group_limit_reached => {
                    drop(entry);
                    scratch_reservation.release(key_bytes);
                    // A group that never existed cannot degrade "only itself":
                    // the group relation as a whole is now a subset.
                    coverage = state.truncate_relation(coverage, &mut file_partitioned);
                    continue;
                }
                Entry::Vacant(entry) => {
                    if scratch_reservation
                        .reserve(size_of::<GroupRows<'_>>() + 32)
                        .is_err()
                    {
                        break 'build None;
                    }
                    entry.insert(GroupRows::default())
                }
            };
            if rows.tuples.len() == state.limits.max_values_per_group {
                // Only this group loses its witness; every other group is intact.
                state.limit_exceeded = true;
                rows.truncated = true;
                any_group_truncated = true;
                continue;
            }
            if scratch_reservation
                .reserve(size_of::<&EvalTuple>())
                .is_err()
            {
                break 'build None;
            }
            rows.tuples.push(tuple);
        }
        if scratch_reservation
            .reserve(
                grouped
                    .len()
                    .saturating_mul(size_of::<(Vec<ScopedValue>, GroupRows<'_>)>()),
            )
            .is_err()
        {
            break 'build None;
        }
        let sorted = grouped.into_iter().collect::<Vec<_>>();
        scratch_reservation.release(sorted.len() * (size_of::<GroupRows<'_>>() + 32));
        Some(sorted)
    };
    let mut grouped = match grouped {
        Some(grouped) => grouped,
        None => {
            scratch_reservation.release_all();
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            Vec::new()
        }
    };
    if !unknown_inputs.is_empty() {
        witness_reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
        witness_reasons.sort();
        witness_reasons.dedup();
    }
    if any_group_truncated {
        witness_reasons.push(PolicyIncompleteReason::PipelineRowBudget);
        witness_reasons.sort();
        witness_reasons.dedup();
    }

    let mut layout = by.to_vec();
    layout.extend(aggregates.iter().map(|aggregate| aggregate.output.clone()));

    state.work.produced_groups = state
        .work
        .produced_groups
        .saturating_add(u64::try_from(grouped.len()).unwrap_or(u64::MAX));
    // Order before materializing tuples so a byte cut retains a deterministic
    // prefix. Equal key values in different files order by file.
    grouped.sort_unstable_by(|(left, _), (right, _)| {
        left.iter()
            .map(|(value, _)| value)
            .cmp(right.iter().map(|(value, _)| value))
            .then_with(|| {
                left.iter()
                    .map(|(_, scope)| scope)
                    .cmp(right.iter().map(|(_, scope)| scope))
            })
    });
    let mut reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut tuples = Vec::new();
    let mut aggregate_contributors = Vec::new();
    'groups: for (key, rows) in grouped {
        state.check_cancelled()?;
        let mut group_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
        let per_aggregate_header_bytes = size_of::<Vec<Vec<Vec<RelationalViolationRow>>>>()
            + aggregates.len() * size_of::<Vec<Vec<RelationalViolationRow>>>();
        if group_reservation
            .reserve(per_aggregate_header_bytes)
            .is_err()
        {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break 'groups;
        }
        let key_bytes = join_key_bytes(&key);
        let (mut values, mut scopes): (Vec<_>, Vec<_>) = key.into_iter().unzip();
        scopes.extend(aggregates.iter().map(|_| None));
        let mut per_aggregate = Vec::with_capacity(aggregates.len());
        for aggregate in aggregates {
            state.check_cancelled()?;
            let mut fold_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
            if fold_reservation
                .reserve(size_of_val(rows.tuples.as_slice()))
                .is_err()
            {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'groups;
            }
            let mut matching = Vec::with_capacity(rows.tuples.len());
            for tuple in &rows.tuples {
                if predicates_match(input, tuple, &aggregate.predicates)? {
                    matching.push(*tuple);
                }
            }
            let value = match fold_matching(input, &matching, aggregate, &mut fold_reservation) {
                Ok(value) => value,
                Err(FoldError::Evaluation(error)) => return Err(error),
                Err(FoldError::Memory) => {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'groups;
                }
            };
            values.push(Some(RowScalar::Integer(value)));
            // Collect contributors only from tuples that satisfied this
            // aggregate's `:where` predicates (#15250). When `:where` filters
            // out every tuple in the group (e.g. an `(at-least 1)` or
            // `(exactly 1)` violation with count 0), fall back to the group's
            // input tuples so the violation still retains its subject row.
            let source_tuples = if matching.is_empty() {
                rows.tuples.as_slice()
            } else {
                matching.as_slice()
            };
            let Ok(aggregate_rows) = collect_contributors(
                source_tuples,
                binding_order,
                state.limits.max_representative_tuples,
                &mut group_reservation,
            ) else {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'groups;
            };
            per_aggregate.push(aggregate_rows);
        }
        let row_file = rows
            .tuples
            .first()
            .and_then(|tuple| tuple.row_file.as_ref())
            .filter(|file| {
                rows.tuples
                    .iter()
                    .all(|tuple| tuple.row_file.as_ref() == Some(*file))
            })
            .cloned();
        let owner_proof = state.owner_proof.filter(|proof| proof.group == relation_id);
        let owner_exhaustive = owner_proof.map(|proof| {
            let owner_index = input.index_of(&proof.left_owner);
            let owner = owner_index.and_then(|index| {
                let first = match rows.tuples.first()?.values.get(index)? {
                    Some(RowScalar::StableId(owner)) => owner.as_str(),
                    _ => return None,
                };
                rows.tuples.iter().all(|tuple| matches!(tuple.values.get(index), Some(Some(RowScalar::StableId(value))) if value == first)).then_some(first)
            });
            let Some(owner) = owner else {
                return coverage.is_exhaustive() && unknown_inputs.is_empty();
            };
            [&proof.left_owner.qualifier, &proof.right_owner.qualifier]
                .iter()
                .all(|binding| inputs.get(binding.as_str()).is_some_and(|source| {
                    state.owner_source_exhaustive(binding, &source.coverage, Some(owner))
                }))
                && unknown_inputs.is_empty()
        });
        let has_unknown_inputs = if owner_proof.is_some() {
            !unknown_inputs.is_empty()
        } else {
            file_partitioned.as_ref().map_or_else(
                || !unknown_inputs.is_empty(),
                |partitioned| partitioned.has_unknown_inputs(row_file.as_deref()),
            )
        };
        let has_unproved_file =
            owner_proof.is_none() && file_partitioned.is_some() && row_file.is_none();
        let witness_sound = !has_unknown_inputs
            && !has_unproved_file
            && !rows.truncated
            && rows.tuples.iter().all(|tuple| tuple.witness_sound);
        let witness_gap = if file_partitioned.is_some() && !witness_sound {
            let mut gap = rows.tuples.iter().fold(None, |gap, tuple| {
                meet_witness_gap(gap, tuple.witness_gap.clone())
            });
            if has_unknown_inputs || has_unproved_file {
                gap = meet_witness_gap(gap, Some(Arc::new(field_unavailable_coverage())));
            }
            if rows.truncated {
                gap = meet_witness_gap(gap, Some(Arc::new(RelationCoverage::row_budget())));
            }
            gap
        } else {
            None
        };
        let before_tuple_contributors = group_reservation.bytes();
        let Ok(contributors) = collect_contributors(
            &rows.tuples,
            binding_order,
            state.limits.max_representative_tuples,
            &mut group_reservation,
        ) else {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break 'groups;
        };
        let tuple_contributors_reserved = group_reservation.bytes() - before_tuple_contributors;
        let tuple = EvalTuple {
            row_file,
            values,
            scopes,
            contributors,
            witness_sound,
            witness_gap,
            may_reasons: merge_may_reasons(rows.tuples.iter().copied()),
            owner_exhaustive,
        };
        // The key values have moved into the output tuple.
        scratch_reservation.release(key_bytes);
        let tuple_remaining_bytes =
            eval_tuple_bytes(&tuple).saturating_sub(tuple_contributors_reserved);
        if group_reservation.reserve(tuple_remaining_bytes).is_err() {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break;
        }
        group_reservation.take_into(&mut reservation);
        tuples.push(tuple);
        aggregate_contributors.push(per_aggregate);
        let member_bytes = size_of_val(rows.tuples.as_slice());
        drop(rows);
        scratch_reservation.release(member_bytes);
    }
    drop(scratch_reservation);
    let mut scoped = key_indices
        .iter()
        .map(|&index| input.scoped[index])
        .collect::<Vec<_>>();
    scoped.extend(aggregates.iter().map(|_| false));

    Ok(EvalRelation {
        layout,
        scoped,
        tuples,
        coverage,
        witness_reasons,
        witness_partition: input.witness_partition.clone(),
        unknown_inputs,
        file_partitioned,
        _memory_reservation: reservation,
        aggregate_contributors: Some(aggregate_contributors),
    })
}

fn collect_contributors(
    tuples: &[&EvalTuple],
    binding_order: &HashMap<String, usize>,
    limit: usize,
    reservation: &mut MemoryReservation,
) -> Result<Vec<Vec<RelationalViolationRow>>, MemoryBudgetExceeded> {
    let count = tuples
        .iter()
        .flat_map(|tuple| tuple.contributors.iter())
        .take(limit)
        .count();
    reservation.reserve(count * size_of::<Vec<RelationalViolationRow>>())?;
    let mut collected = Vec::with_capacity(count);
    for contributor in tuples
        .iter()
        .flat_map(|tuple| tuple.contributors.iter())
        .take(limit)
    {
        reservation.reserve(contributor_rows_heap_bytes(contributor))?;
        let mut rows = contributor.clone();
        rows.sort_by_key(|row| {
            binding_order
                .get(row.binding.as_str())
                .copied()
                .unwrap_or(usize::MAX)
        });
        collected.push(rows);
    }
    Ok(collected)
}

#[derive(Debug, Default)]
struct GroupRows<'a> {
    tuples: Vec<&'a EvalTuple>,
    truncated: bool,
}

enum FoldError {
    Evaluation(RelationalAssertionEvaluationError),
    Memory,
}

impl From<RelationalAssertionEvaluationError> for FoldError {
    fn from(error: RelationalAssertionEvaluationError) -> Self {
        Self::Evaluation(error)
    }
}

impl From<MemoryBudgetExceeded> for FoldError {
    fn from(_: MemoryBudgetExceeded) -> Self {
        Self::Memory
    }
}

/// Fold one group's `:where`-matching rows into the integer an assertion compares.
fn fold_matching(
    relation: &EvalRelation,
    matching: &[&EvalTuple],
    aggregate: &IrAggregate,
    reservation: &mut MemoryReservation,
) -> Result<u64, FoldError> {
    let value_index = aggregate
        .value
        .as_ref()
        .map(|column| {
            relation.index_of(column).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: column.qualifier.clone(),
                }
            })
        })
        .transpose()?;
    let values = || {
        value_index.into_iter().flat_map(|index| {
            matching
                .iter()
                .map(move |tuple| tuple.values[index].as_ref())
        })
    };
    Ok(match aggregate.op {
        IrAggregateOp::Count => matching.len() as u64,
        IrAggregateOp::CountDistinct => {
            let index = value_index.expect("validated count-distinct value");
            distinct_values(matching, index, relation.scoped[index], reservation)?.len() as u64
        }
        IrAggregateOp::Min => integers(values()).min().unwrap_or(0),
        IrAggregateOp::Max => integers(values()).max().unwrap_or(0),
        // An absent value is not `true`, so `any` ignores it and `all` fails on
        // it. An empty group is vacuously `all`.
        IrAggregateOp::Any => {
            u64::from(values().any(|value| value == Some(&RowScalar::Boolean(true))))
        }
        IrAggregateOp::All => {
            u64::from(values().all(|value| value == Some(&RowScalar::Boolean(true))))
        }
        IrAggregateOp::SetEqual | IrAggregateOp::Subset => {
            let (left, right) = aggregate.sets.as_ref().expect("validated set operands");
            let left_index = relation.index_of(left).expect("validated left set column");
            let right_index = relation
                .index_of(right)
                .expect("validated right set column");
            let same_file = relation.scoped[left_index] && relation.scoped[right_index];
            let left = distinct_values(matching, left_index, same_file, reservation)?;
            let right = distinct_values(matching, right_index, same_file, reservation)?;
            u64::from(match aggregate.op {
                IrAggregateOp::SetEqual => left == right,
                IrAggregateOp::Subset => left.is_subset(&right),
                _ => unreachable!("set fold"),
            })
        }
        IrAggregateOp::OrderedEqual => {
            let sequences = aggregate
                .sequences
                .as_ref()
                .expect("a validated ordered fold declares both sequences");
            let left_value = relation.index_of(&sequences.left.value).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: sequences.left.value.qualifier.clone(),
                }
            })?;
            let right_value = relation.index_of(&sequences.right.value).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: sequences.right.value.qualifier.clone(),
                }
            })?;
            let same_file = relation.scoped[left_value] && relation.scoped[right_value];
            let left =
                ordered_sequence(relation, matching, &sequences.left, same_file, reservation)?;
            let right =
                ordered_sequence(relation, matching, &sequences.right, same_file, reservation)?;
            u64::from(left.is_some() && left == right)
        }
    })
}

fn distinct_values(
    tuples: &[&EvalTuple],
    index: usize,
    same_file: bool,
    reservation: &mut MemoryReservation,
) -> Result<HashSet<ScopedValue>, MemoryBudgetExceeded> {
    let mut values = HashSet::new();
    for tuple in tuples {
        if tuple.values[index].is_none() {
            continue;
        }
        let bytes = size_of::<ScopedValue>()
            + scoped_heap_bytes(
                &tuple.values[index],
                tuple_value_scope(tuple, index, same_file),
            )
            + 32;
        reservation.reserve(bytes)?;
        if !values.insert(scoped_value(tuple, index, same_file)) {
            reservation.release(bytes);
        }
    }
    Ok(values)
}

fn integers<'a>(values: impl Iterator<Item = Option<&'a RowScalar>>) -> impl Iterator<Item = u64> {
    values.filter_map(|value| match value {
        Some(RowScalar::Integer(value)) => Some(*value),
        _ => None,
    })
}

/// One recovered sequence: each stated position with the value read there,
/// ascending by position.
type OrderedSequence = Vec<(u64, ScopedValue)>;

/// Recover one ordered sequence from a group's contributing tuples.
///
/// A joined tuple set has no inherent order, so the sequence comes from the
/// position each row states about itself. Two rows that state the same
/// position must therefore agree on the value; if they do not, the sequence is
/// not defined and the answer is `None`, which the caller reads as "parity is
/// not proven" rather than as "the lists differ in a specific way". A row whose
/// position is absent is undecidable for the same reason.
fn ordered_sequence(
    relation: &EvalRelation,
    tuples: &[&EvalTuple],
    sequence: &IrOrderedSequence,
    same_file: bool,
    reservation: &mut MemoryReservation,
) -> Result<Option<OrderedSequence>, FoldError> {
    let position_index = relation.index_of(&sequence.position).ok_or_else(|| {
        RelationalAssertionEvaluationError::MissingTupleBinding {
            binding: sequence.position.qualifier.clone(),
        }
    })?;
    let value_index = relation.index_of(&sequence.value).ok_or_else(|| {
        RelationalAssertionEvaluationError::MissingTupleBinding {
            binding: sequence.value.qualifier.clone(),
        }
    })?;
    let mut positions: HashMap<u64, ScopedValue> = HashMap::new();
    let initial_bytes = reservation.bytes();
    let bucket_bytes = size_of::<(u64, ScopedValue)>() + 32;
    for tuple in tuples {
        let Some(RowScalar::Integer(position)) = &tuple.values[position_index] else {
            drop(positions);
            reservation.release(reservation.bytes() - initial_bytes);
            return Ok(None);
        };
        let value = &tuple.values[value_index];
        let scope = tuple_value_scope(tuple, value_index, same_file);
        match positions.entry(*position) {
            Entry::Occupied(entry) => {
                let (seen_value, seen_scope) = entry.get();
                if seen_value != value || seen_scope.as_ref() != scope {
                    drop(positions);
                    reservation.release(reservation.bytes() - initial_bytes);
                    return Ok(None);
                }
            }
            Entry::Vacant(entry) => {
                reservation.reserve(bucket_bytes + scoped_heap_bytes(value, scope))?;
                entry.insert((value.clone(), scope.cloned()));
            }
        }
    }
    reservation.reserve(
        positions
            .len()
            .saturating_mul(size_of::<(u64, ScopedValue)>()),
    )?;
    let mut ordered = positions.into_iter().collect::<Vec<_>>();
    reservation.release(ordered.len() * bucket_bytes);
    ordered.sort_unstable_by_key(|(position, _)| *position);
    Ok(Some(ordered))
}

/// Evaluate a conjunction of row tests.
///
/// Every comparison against an absent value is false, including `ne`: a policy
/// that means "absent" writes `is-null`, so an unread field never satisfies a
/// test written about read ones.
fn column_is_site(schema: &IrSchema, column: &IrColumn) -> bool {
    schema
        .field(column)
        .is_some_and(|field| field.scalar_type == CodeQueryRowScalarType::SiteValue)
}

fn predicate_reads_site(schema: &IrSchema, predicate: &IrPredicate) -> bool {
    match predicate {
        IrPredicate::Compare { left, right, .. } => {
            column_is_site(schema, left)
                || matches!(right, IrOperand::Column(column) if column_is_site(schema, column))
        }
        IrPredicate::InSet { column, .. } | IrPredicate::ResolvedIdentitySet { column, .. } => {
            column_is_site(schema, column)
        }
        IrPredicate::IsNull { .. } => false,
    }
}

fn column_has_missing_site(
    schema: &IrSchema,
    relation: &EvalRelation,
    tuple: &EvalTuple,
    column: &IrColumn,
) -> bool {
    column_is_site(schema, column)
        && relation
            .index_of(column)
            .is_some_and(|index| tuple.values[index].is_none())
}

fn predicate_has_missing_site(
    schema: &IrSchema,
    relation: &EvalRelation,
    tuple: &EvalTuple,
    predicate: &IrPredicate,
) -> bool {
    match predicate {
        IrPredicate::Compare { left, right, .. } => {
            column_has_missing_site(schema, relation, tuple, left)
                || matches!(right, IrOperand::Column(column) if column_has_missing_site(schema, relation, tuple, column))
        }
        IrPredicate::InSet { column, .. } | IrPredicate::ResolvedIdentitySet { column, .. } => {
            column_has_missing_site(schema, relation, tuple, column)
        }
        IrPredicate::IsNull { .. } => false,
    }
}

fn predicates_match(
    relation: &EvalRelation,
    tuple: &EvalTuple,
    predicates: &[IrPredicate],
) -> EvalResult<bool> {
    for predicate in predicates {
        let holds = match predicate {
            IrPredicate::Compare { left, op, right } => {
                let predicate_left = left;
                let left = read(relation, tuple, left)?;
                match right {
                    IrOperand::Literal(literal) => left
                        .as_ref()
                        .is_some_and(|left| compare_literal(left, *op, literal)),
                    IrOperand::Column(column) => {
                        let right = read(relation, tuple, column)?;
                        let same_file = scopes_agree(relation, tuple, predicate_left, column)?;
                        match (left, right) {
                            (Some(left), Some(right)) => match op {
                                // Equal row-file-scoped ids in two files name
                                // two entities (#15052).
                                IrCompareOp::Eq => same_file && compare_scalars(&left, *op, &right),
                                IrCompareOp::Ne => {
                                    !same_file || compare_scalars(&left, *op, &right)
                                }
                                _ => compare_scalars(&left, *op, &right),
                            },
                            _ => false,
                        }
                    }
                }
            }
            IrPredicate::IsNull { column, negated } => {
                read(relation, tuple, column)?.is_none() != *negated
            }
            IrPredicate::InSet { column, values } => {
                let actual = read(relation, tuple, column)?;
                actual.is_some_and(|actual| {
                    values
                        .iter()
                        .any(|literal| scalar_matches_literal(&actual, literal))
                })
            }
            IrPredicate::ResolvedIdentitySet { column, identities } => {
                let actual = read(relation, tuple, column)?;
                actual.is_some_and(|actual| {
                    matches!(actual, RowScalar::StableId(value) if identities.binary_search(&value).is_ok())
                })
            }
        };
        if !holds {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether two columns' values may name the same entity: always, unless both
/// are row-file-scoped ids from different files.
fn scopes_agree(
    relation: &EvalRelation,
    tuple: &EvalTuple,
    left: &IrColumn,
    right: &IrColumn,
) -> EvalResult<bool> {
    let index = |column: &IrColumn| {
        relation.index_of(column).ok_or_else(|| {
            RelationalAssertionEvaluationError::MissingTupleBinding {
                binding: column.qualifier.clone(),
            }
        })
    };
    let (left, right) = (index(left)?, index(right)?);
    Ok(!(relation.scoped[left] && relation.scoped[right])
        || tuple.scopes[left] == tuple.scopes[right])
}

fn read(
    relation: &EvalRelation,
    tuple: &EvalTuple,
    column: &IrColumn,
) -> EvalResult<Option<RowScalar>> {
    let index = relation.index_of(column).ok_or_else(|| {
        RelationalAssertionEvaluationError::MissingTupleBinding {
            binding: column.qualifier.clone(),
        }
    })?;
    Ok(tuple.values[index].clone())
}

fn compare_literal(actual: &RowScalar, op: IrCompareOp, expected: &RowLiteral) -> bool {
    match op {
        IrCompareOp::Eq => scalar_matches_literal(actual, expected),
        IrCompareOp::Ne => !scalar_matches_literal(actual, expected),
        IrCompareOp::Lt | IrCompareOp::Le | IrCompareOp::Gt | IrCompareOp::Ge => {
            match (actual, expected) {
                (RowScalar::Integer(actual), RowLiteral::Integer(expected)) => {
                    ordered(*actual, op, *expected)
                }
                _ => false,
            }
        }
    }
}

fn compare_scalars(left: &RowScalar, op: IrCompareOp, right: &RowScalar) -> bool {
    match op {
        IrCompareOp::Eq => left == right,
        IrCompareOp::Ne => left != right,
        IrCompareOp::Lt | IrCompareOp::Le | IrCompareOp::Gt | IrCompareOp::Ge => {
            match (left, right) {
                (RowScalar::Integer(left), RowScalar::Integer(right)) => ordered(*left, op, *right),
                _ => false,
            }
        }
    }
}

const fn ordered(left: u64, op: IrCompareOp, right: u64) -> bool {
    match op {
        IrCompareOp::Lt => left < right,
        IrCompareOp::Le => left <= right,
        IrCompareOp::Gt => left > right,
        IrCompareOp::Ge => left >= right,
        IrCompareOp::Eq => left == right,
        IrCompareOp::Ne => left != right,
    }
}

fn scalar_matches_literal(actual: &RowScalar, expected: &RowLiteral) -> bool {
    if !actual
        .scalar_type()
        .accepts_literal_type(row_literal_type(expected))
    {
        return false;
    }
    match (actual, expected) {
        (RowScalar::StableId(actual), RowLiteral::String(expected))
        | (RowScalar::String(actual), RowLiteral::String(expected))
        | (RowScalar::DeclarationIdentity(actual), RowLiteral::String(expected))
        | (RowScalar::ConstrainedEnum(actual), RowLiteral::ConstrainedEnum(expected)) => {
            actual == expected
        }
        (RowScalar::StringList(actual), RowLiteral::StringList(expected)) => actual == expected,
        (RowScalar::IntegerList(actual), RowLiteral::IntegerList(expected)) => actual == expected,
        (RowScalar::Integer(actual), RowLiteral::Integer(expected)) => actual == expected,
        (RowScalar::Boolean(actual), RowLiteral::Boolean(expected)) => actual == expected,
        (
            RowScalar::SiteValue(brokk_bifrost_rql_api::structural::results::SiteConstant::Str(
                actual,
            )),
            RowLiteral::String(expected),
        ) => actual.as_ref() == expected,
        (
            RowScalar::SiteValue(brokk_bifrost_rql_api::structural::results::SiteConstant::Bool(
                actual,
            )),
            RowLiteral::Boolean(expected),
        ) => actual == expected,
        _ => false,
    }
}

fn row_field(
    row: &UnitRowItem,
    binding: &RowBindingName,
    field: &str,
) -> EvalResult<Option<RowScalar>> {
    if row.field_is_unknown(field) {
        return Err(RelationalAssertionEvaluationError::RowFieldUnavailable {
            binding: binding.as_str().to_string(),
            field: field.to_string(),
        });
    }
    row.field(field)
        .map(|value| value.map(RowScalar::from))
        .map_err(|_| RelationalAssertionEvaluationError::RowField {
            binding: binding.as_str().to_string(),
            field: field.to_string(),
        })
}

/// Explicit modeled certainty is independent of relation coverage. Missing,
/// unsupported, or truncated input alone never manufactures may evidence.
///
/// A row is explicit may evidence when it models a `may` or `possible`
/// relation, or when it carries one of `undecided_selections`: a field holding
/// an undecided label that the binding's filter named with `eq` or `in`, so the
/// policy selected the row as an undecided candidate (#14547). An undecided
/// label the filter did not name, such as an open `region_first` on a proven
/// unreachable statement, or one that only passed a presence test, leaves the
/// row decided.
fn row_may_reasons(
    row: &UnitRowItem,
    undecided_selections: &[(String, String)],
) -> Vec<CertaintyReason> {
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;
    let field = |name| {
        row.fields
            .iter()
            .find(|field| field.name.as_ref() == name)
            .map(|field| &field.value)
    };
    let reason = || {
        row.evidence
            .as_ref()
            .and_then(|evidence| evidence.reason.as_deref())
            .or_else(|| match field("reason") {
                Some(UnitRowScalar::String(reason) | UnitRowScalar::ConstrainedEnum(reason)) => {
                    Some(reason.as_ref())
                }
                _ => None,
            })
    };
    let mut reasons = Vec::new();
    if let Some(UnitRowScalar::ConstrainedEnum(certainty)) = field("certainty")
        && matches!(certainty.as_ref(), "may" | "possible")
    {
        reasons.push(CertaintyReason::MayEvidence {
            reason: reason().unwrap_or("explicit may row").to_string(),
        });
    }
    for value in &row.fields {
        let UnitRowScalar::ConstrainedEnum(label) = &value.value else {
            continue;
        };
        let selected = undecided_selections
            .iter()
            .any(|(name, selected)| **name == *value.name && **selected == **label);
        if selected {
            let selected = format!("{}={label}", value.name);
            reasons.push(CertaintyReason::MayEvidence {
                reason: match reason() {
                    Some(reason) => format!("{selected}: {reason}"),
                    None => selected,
                },
            });
        }
    }
    reasons
}

fn merge_may_reasons<'a>(tuples: impl IntoIterator<Item = &'a EvalTuple>) -> Vec<CertaintyReason> {
    let mut reasons = tuples
        .into_iter()
        .flat_map(|tuple| tuple.may_reasons.iter().cloned())
        .collect::<Vec<_>>();
    reasons.sort();
    reasons.dedup();
    reasons
}

#[cfg(test)]
#[test]
fn site_constant_literals_remain_typed_in_relational_predicates() {
    use brokk_bifrost_rql_api::structural::results::SiteConstant;
    let truth = RowScalar::SiteValue(SiteConstant::Bool(true));
    let text = RowScalar::SiteValue(SiteConstant::Str("true".into()));
    assert!(scalar_matches_literal(&truth, &RowLiteral::Boolean(true)));
    assert!(!scalar_matches_literal(
        &truth,
        &RowLiteral::String("true".into())
    ));
    assert!(scalar_matches_literal(
        &text,
        &RowLiteral::String("true".into())
    ));
    assert!(!scalar_matches_literal(&text, &RowLiteral::Boolean(true)));
}

#[cfg(test)]
mod nilness_certainty_tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
    use brokk_bifrost_rql_api::structural::search::unit_rows::{UnitRowField, UnitRowScalar};

    #[test]
    fn possible_nilness_reason_is_may_evidence() {
        let row = UnitRowItem {
            domain: DetailedCodeQueryDomain::NilnessOperation,
            path: "main.go".into(),
            range: None,
            evidence: None,
            coverage: None,
            fields: vec![
                UnitRowField {
                    name: "certainty".into(),
                    value: UnitRowScalar::ConstrainedEnum("possible".into()),
                },
                UnitRowField {
                    name: "reason".into(),
                    value: UnitRowScalar::ConstrainedEnum("nil_path_condition_undecided".into()),
                },
            ],
            projected_field_names: Vec::new(),
            unknown_fields: Vec::new(),
            terminal: None,
            provenance: Vec::new(),
            provenance_truncated: false,
        };
        assert_eq!(
            row_may_reasons(&row, &[]),
            vec![CertaintyReason::MayEvidence {
                reason: "nil_path_condition_undecided".into()
            }]
        );
    }
}
