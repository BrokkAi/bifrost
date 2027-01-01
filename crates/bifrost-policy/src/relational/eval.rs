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
#[cfg(test)]
pub(crate) use replay::replay_candidate_ir;
pub(crate) use replay::{ReplayConstraints, ReplayInput, replay_candidate_ir_with_may_evidence};

/// Whether relational assertion witnessing publishes explicit `may` evidence as
/// `FindingCertainty::Possible` violations or withholds it as an unmet
/// obligation (matching `on-unknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MayEvidencePolicy {
    WithholdAsObligation,
    PublishAsPossible,
}

impl MayEvidencePolicy {
    pub(crate) const fn from_verdict(verdict: crate::definition::UnknownVerdict) -> Self {
        match verdict {
            crate::definition::UnknownVerdict::TreatMayAsFinding => Self::PublishAsPossible,
            crate::definition::UnknownVerdict::Abstain
            | crate::definition::UnknownVerdict::WarnUnreliable
            | crate::definition::UnknownVerdict::FailClosed => Self::WithholdAsObligation,
        }
    }
}

fn evidence_is_witnessed(
    witness_sound: bool,
    may_reasons: &MayEvidence,
    may_evidence: MayEvidencePolicy,
) -> (bool, bool) {
    let may_blocked = witness_sound
        && matches!(may_evidence, MayEvidencePolicy::WithholdAsObligation)
        && may_reasons.has_may();
    (witness_sound && !may_blocked, may_blocked)
}

const fn is_monotone_non_decreasing_fold(op: IrAggregateOp) -> bool {
    match op {
        IrAggregateOp::Count
        | IrAggregateOp::CountDistinct
        | IrAggregateOp::Max
        | IrAggregateOp::Any => true,
        IrAggregateOp::Min
        | IrAggregateOp::All
        | IrAggregateOp::SetEqual
        | IrAggregateOp::Subset
        | IrAggregateOp::OrderedEqual => false,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefiniteLowerBoundVerdict {
    Violated(u64),
    Satisfied,
}

pub(super) const fn cardinality_satisfied_by(cardinality: AssertCardinality, actual: u64) -> bool {
    match cardinality {
        AssertCardinality::Exactly(count) => actual == count as u64,
        AssertCardinality::AtLeast(count) => actual >= count as u64,
        AssertCardinality::AtMost(count) => actual <= count as u64,
    }
}

fn definite_lower_bound_verdict(
    cardinality: AssertCardinality,
    witness_sound: bool,
    definite_lower_bound: Option<u64>,
) -> Option<DefiniteLowerBoundVerdict> {
    if !witness_sound {
        return None;
    }
    let definite_value = definite_lower_bound?;
    if exceeds_upper_bound(cardinality, definite_value) {
        Some(DefiniteLowerBoundVerdict::Violated(definite_value))
    } else if matches!(cardinality, AssertCardinality::AtLeast(_))
        && cardinality_satisfied_by(cardinality, definite_value)
    {
        Some(DefiniteLowerBoundVerdict::Satisfied)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaySettlement {
    Legacy,
    CertainPass,
    DefiniteLowerViolation(u64),
    World(NamedWorld),
    UnprovenPass,
    NoCoherentWitness,
}

#[allow(clippy::too_many_arguments)]
fn settle_assertion(
    cardinality: AssertCardinality,
    aggregate: &IrAggregate,
    actual: u64,
    has_may: bool,
    witnessed: bool,
    definite_lower: Option<u64>,
    policy: MayEvidencePolicy,
    evidence: Option<&AggregateEvidence>,
    exhaustive: bool,
    coverage_blocked: bool,
    world_all_blocked: bool,
    declared_inconclusive: bool,
    entry_may: &MayEvidence,
) -> MaySettlement {
    if pure_range_invariant(cardinality, aggregate) {
        return MaySettlement::CertainPass;
    }
    if !has_may {
        return MaySettlement::Legacy;
    }
    if let Some(verdict) = definite_lower_bound_verdict(cardinality, witnessed, definite_lower) {
        match verdict {
            DefiniteLowerBoundVerdict::Satisfied => return MaySettlement::CertainPass,
            DefiniteLowerBoundVerdict::Violated(value)
                if policy == MayEvidencePolicy::WithholdAsObligation =>
            {
                return MaySettlement::DefiniteLowerViolation(value);
            }
            DefiniteLowerBoundVerdict::Violated(_) => {}
        }
    }
    if witnessed
        && exhaustive
        && let Some((lo, hi)) = evidence.and_then(|entry| entry.bounds)
    {
        let always = match cardinality {
            AssertCardinality::AtLeast(k) => lo >= k as u64,
            AssertCardinality::AtMost(k) => hi <= k as u64,
            AssertCardinality::Exactly(k) => lo == k as u64 && hi == k as u64,
        };
        if always {
            return MaySettlement::CertainPass;
        }
    }
    if !witnessed || coverage_blocked {
        return MaySettlement::Legacy;
    }
    if policy == MayEvidencePolicy::WithholdAsObligation {
        return if cardinality_satisfied_by(cardinality, actual)
            && matches!(
                aggregate.op,
                IrAggregateOp::All
                    | IrAggregateOp::Min
                    | IrAggregateOp::SetEqual
                    | IrAggregateOp::Subset
                    | IrAggregateOp::OrderedEqual
            ) {
            MaySettlement::UnprovenPass
        } else {
            MaySettlement::Legacy
        };
    }
    if let Some(entry) = evidence {
        let all = entry.all_world.as_ref().filter(|world| {
            !world_all_blocked
                && !cardinality_satisfied_by(cardinality, world.actual)
                && (world.may_evidence.has_may() || entry.may_evidence.has_may())
        });
        let none = entry.none_world.as_ref().filter(|world| {
            exhaustive
                && is_monotone_non_decreasing_fold(aggregate.op)
                && world.has_matching
                && !world.contributors.is_empty()
                && world.may_evidence.has_may()
                && exceeds_upper_bound(cardinality, world.actual)
        });
        if all.is_some_and(|world| {
            declared_inconclusive
                || selected_world_may_evidence(
                    cardinality,
                    aggregate,
                    NamedWorld::All,
                    world,
                    entry_may,
                )
                .publication_failure()
                .is_none()
        }) {
            return MaySettlement::World(NamedWorld::All);
        }
        if none.is_some_and(|world| {
            declared_inconclusive || world.may_evidence.publication_failure().is_none()
        }) {
            return MaySettlement::World(NamedWorld::None);
        }
        if all.is_some() {
            return MaySettlement::World(NamedWorld::All);
        }
        if none.is_some() {
            return MaySettlement::World(NamedWorld::None);
        }
    }
    if cardinality_satisfied_by(cardinality, actual) {
        MaySettlement::UnprovenPass
    } else {
        MaySettlement::NoCoherentWitness
    }
}

fn pure_range_invariant(cardinality: AssertCardinality, aggregate: &IrAggregate) -> bool {
    let boolean = matches!(
        aggregate.op,
        IrAggregateOp::Any
            | IrAggregateOp::All
            | IrAggregateOp::SetEqual
            | IrAggregateOp::Subset
            | IrAggregateOp::OrderedEqual
    );
    matches!(cardinality, AssertCardinality::AtLeast(0))
        || (boolean && matches!(cardinality, AssertCardinality::AtMost(n) if n >= 1))
        || (aggregate.op == IrAggregateOp::Count
            && aggregate.predicates.is_empty()
            && matches!(cardinality, AssertCardinality::AtLeast(n) if n <= 1))
}

/// Strong and weak reference counts stored alongside `T` inside `Arc`'s
/// heap allocation.
const ARC_INNER_HEADER_BYTES: usize = 2 * size_of::<usize>();

const fn shared_reason_payload_bytes(text_len: usize) -> usize {
    ARC_INNER_HEADER_BYTES
        .saturating_add(size_of::<SharedCertaintyReason>())
        .saturating_add(text_len)
}

#[derive(Debug)]
pub(super) struct SharedCertaintyReason {
    reason: CertaintyReason,
    _reservation: MemoryReservation,
}

#[derive(Debug)]
pub(super) struct SharedWitnessGap {
    id: u64,
    coverage: RelationCoverage,
    _reservation: MemoryReservation,
}

impl std::ops::Deref for SharedWitnessGap {
    type Target = RelationCoverage;

    fn deref(&self) -> &Self::Target {
        &self.coverage
    }
}

#[derive(Debug, Clone, Default)]
struct ViolationReasonReservation {
    _reservation: Option<Arc<MemoryReservation>>,
}

impl ViolationReasonReservation {
    fn new(reservation: MemoryReservation) -> Self {
        Self {
            _reservation: (reservation.bytes() > 0).then(|| Arc::new(reservation)),
        }
    }
}

impl PartialEq for ViolationReasonReservation {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ViolationReasonReservation {}

#[derive(Debug)]
pub(super) struct SharedMayEvidence {
    evidence: MayEvidence,
    _reservation: MemoryReservation,
}

#[derive(Debug, Clone, Default)]
pub(super) enum MayEvidence {
    #[default]
    Definite,
    Withheld,
    ReasonOverflow,
    Possible(Vec<Arc<SharedCertaintyReason>>),
    Shared(Arc<SharedMayEvidence>),
}

impl MayEvidence {
    fn publication_failure(&self) -> Option<MayObligationCause> {
        match self {
            Self::ReasonOverflow => Some(MayObligationCause::ReasonOverflow),
            Self::Shared(shared) => shared.evidence.publication_failure(),
            Self::Possible(reasons)
                if reasons.is_empty()
                    || reasons
                        .iter()
                        .any(|reason| reason.reason.validate().is_err()) =>
            {
                Some(MayObligationCause::UnrepresentableReason)
            }
            _ => None,
        }
    }
    fn is_definite(&self) -> bool {
        matches!(self, Self::Definite)
    }
    fn has_may(&self) -> bool {
        !self.is_definite()
    }
    fn handle_bytes(&self) -> usize {
        match self {
            Self::Possible(reasons) => reasons.capacity() * size_of::<Arc<SharedCertaintyReason>>(),
            _ => 0,
        }
    }
    fn finding_reason_bytes(&self) -> usize {
        match self {
            Self::Shared(shared) => shared.evidence.finding_reason_bytes(),
            Self::Possible(reasons) => reasons
                .iter()
                .map(|shared| crate::retained::RetainedSize::retained_size(&shared.reason))
                .fold(0usize, usize::saturating_add),
            _ => 0,
        }
    }
    fn to_finding_reasons(&self) -> Vec<CertaintyReason> {
        match self {
            Self::Shared(shared) => shared.evidence.to_finding_reasons(),
            Self::Possible(reasons) => reasons.iter().map(|reason| reason.reason.clone()).collect(),
            _ => Vec::new(),
        }
    }
}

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
    CoverageExtent, CoveragePartition, FilePartitionedCoverage, FilePartitionedInput,
    MAX_RETAINED_RELATIONAL_OBLIGATIONS, MayObligationCause, RelationCoverage, RelationalInput,
    RelationalObligation, RelationalObligationKind, row_file,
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
    /// True when `actual` is a proved definite lower bound (additional `may`
    /// rows were withheld) rather than the exact aggregate value.
    pub is_lower_bound: bool,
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
    /// Keeps owned `Possible` violation reason bytes charged to
    /// `ExecutionMemoryBudget` until the evaluation (and its violations) drop.
    violation_reason_reservation: ViolationReasonReservation,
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

fn invalid_plan(message: &str) -> RelationalAssertionEvaluationError {
    RelationalAssertionEvaluationError::InvalidPlan {
        message: message.to_owned(),
    }
}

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
    /// Presence in the two canonical source worlds.
    in_all_world: bool,
    in_none_world: bool,
    /// Whether this tuple's presence is established. See `coverage`.
    witness_sound: bool,
    /// The local evidence that blocked this tuple's witness.
    witness_gap: Option<Arc<SharedWitnessGap>>,
    // Independent of coverage and kept across every operator, including rows
    // omitted from the bounded representative list.
    may_evidence: MayEvidence,
    /// Owner-specific completeness on the final certified group only.
    owner_exhaustive: Option<bool>,
}

fn is_decisive_blocker(tuple: &EvalTuple) -> bool {
    tuple.witness_sound && tuple.may_evidence.is_definite()
}

/// One materialized relation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NamedWorld {
    All,
    None,
}

#[derive(Debug)]
struct WorldAggregate {
    actual: u64,
    contributors: Vec<Vec<RelationalViolationRow>>,
    may_evidence: MayEvidence,
    causal_may_evidence: Option<MayEvidence>,
    has_matching: bool,
}

fn selected_world_may_evidence<'a>(
    cardinality: AssertCardinality,
    aggregate: &IrAggregate,
    world: NamedWorld,
    entry: &'a WorldAggregate,
    fallback: &'a MayEvidence,
) -> &'a MayEvidence {
    let selected = if world == NamedWorld::All
        && !(is_monotone_non_decreasing_fold(aggregate.op)
            && exceeds_upper_bound(cardinality, entry.actual))
    {
        entry
            .causal_may_evidence
            .as_ref()
            .unwrap_or(&entry.may_evidence)
    } else {
        &entry.may_evidence
    };
    if selected.is_definite() {
        fallback
    } else {
        selected
    }
}

#[derive(Debug, Default)]
struct AggregateEvidence {
    contributors: Vec<Vec<RelationalViolationRow>>,
    may_evidence: MayEvidence,
    /// For a monotone fold whose assertion can use a definite lower bound,
    /// the definite value and any needed bounded violation contributors.
    definite_lower_bound: Option<(u64, Vec<Vec<RelationalViolationRow>>)>,
    has_may: bool,
    bounds: Option<(u64, u64)>,
    all_world: Option<WorldAggregate>,
    none_world: Option<WorldAggregate>,
}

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
    /// Per-tuple, per-aggregate bounded evidence for grouped relations (`None`
    /// on non-grouped relations so base/filter/join tuples carry zero extra
    /// memory). Indexed by `[tuple_index][aggregate_index]`.
    aggregate_evidence: Option<Vec<Vec<AggregateEvidence>>>,
}

impl EvalRelation {
    fn index_of(&self, column: &IrColumn) -> Option<usize> {
        index_of_column(self.layout.iter(), column)
    }

    fn aggregate_evidence(
        &self,
        tuple_index: usize,
        aggregate_index: Option<usize>,
    ) -> Option<&AggregateEvidence> {
        self.aggregate_evidence
            .as_ref()?
            .get(tuple_index)?
            .get(aggregate_index?)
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

#[derive(Debug)]
pub(super) enum WitnessGapError {
    Memory,
    Cancelled,
}

impl From<MemoryBudgetExceeded> for WitnessGapError {
    fn from(_error: MemoryBudgetExceeded) -> Self {
        Self::Memory
    }
}

#[derive(PartialEq, Eq)]
pub(super) struct LocalCoverageKey<'a>(&'a RelationCoverage);

impl std::hash::Hash for LocalCoverageKey<'_> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        match self.0.extent() {
            CoverageExtent::Exhaustive => 0u8.hash(state),
            CoverageExtent::ProvenSubset => 1u8.hash(state),
            CoverageExtent::Incomplete { reasons } => {
                2u8.hash(state);
                reasons.hash(state);
            }
            CoverageExtent::Unsupported { capability } => {
                3u8.hash(state);
                capability.hash(state);
            }
        }
        self.0.partition().truncated().hash(state);
        for root in self.0.partition().roots() {
            root.family.label().hash(state);
            root.root.hash(state);
        }
    }
}

fn hash_table_bytes<K, V>(buckets: usize) -> usize {
    // Hashbrown allocates aligned buckets followed by one control byte per
    // bucket and a 16-byte control tail.
    if buckets == 0 {
        return 0;
    }
    let alignment = std::mem::align_of::<(K, V)>().max(16);
    let entries = buckets.saturating_mul(size_of::<(K, V)>());
    let control_offset = entries.saturating_add(alignment - 1) & !(alignment - 1);
    control_offset.saturating_add(buckets).saturating_add(16)
}

fn insert_reserved_map<K: Eq + std::hash::Hash, V>(
    map: &mut HashMap<K, V>,
    reservation: &mut MemoryReservation,
    key: K,
    value: V,
) -> Result<(), MemoryBudgetExceeded> {
    let buckets = |capacity: usize| {
        if capacity == 0 {
            0
        } else {
            capacity.saturating_add(1).next_power_of_two()
        }
    };
    if map.len() >= map.capacity() {
        let old = buckets(map.capacity());
        let next = if old == 0 { 4 } else { old.saturating_mul(2) };
        reservation.reserve(hash_table_bytes::<K, V>(next))?;
    }
    map.insert(key, value);
    let actual = hash_table_bytes::<K, V>(buckets(map.capacity()));
    debug_assert!(
        actual <= reservation.bytes(),
        "hash table grew beyond its reservation"
    );
    if actual > reservation.bytes() {
        reservation.reserve(actual - reservation.bytes())?;
    } else {
        reservation.release(reservation.bytes() - actual);
    }
    Ok(())
}

pub(super) enum GapInput<'a> {
    Shared(&'a Arc<SharedWitnessGap>),
    Borrowed(&'a RelationCoverage),
}

impl GapInput<'_> {
    fn coverage(&self) -> &RelationCoverage {
        match self {
            Self::Shared(gap) => &gap.coverage,
            Self::Borrowed(coverage) => coverage,
        }
    }
}

enum FoldAcc {
    Empty,
    Shared(Arc<SharedWitnessGap>),
    Owned(RelationCoverage),
}

impl FoldAcc {
    fn coverage(&self) -> Option<&RelationCoverage> {
        match self {
            Self::Empty => None,
            Self::Shared(gap) => Some(&gap.coverage),
            Self::Owned(coverage) => Some(coverage),
        }
    }
}

pub(super) struct WitnessGapMemo<'a> {
    budget: Arc<ExecutionMemoryBudget>,
    pairs_reservation: MemoryReservation,
    locals_reservation: MemoryReservation,
    pub(super) pairs: HashMap<(u64, u64), Arc<SharedWitnessGap>>,
    global: Option<Arc<SharedWitnessGap>>,
    unknown: Option<Arc<SharedWitnessGap>>,
    pub(super) locals: HashMap<LocalCoverageKey<'a>, Arc<SharedWitnessGap>>,
    coverage_ptr: Option<*const FilePartitionedCoverage>,
}

impl<'a> WitnessGapMemo<'a> {
    pub(super) fn new(budget: &Arc<ExecutionMemoryBudget>) -> Self {
        Self {
            budget: Arc::clone(budget),
            pairs_reservation: MemoryReservation::new(Arc::clone(budget)),
            locals_reservation: MemoryReservation::new(Arc::clone(budget)),
            pairs: HashMap::new(),
            global: None,
            unknown: None,
            locals: HashMap::new(),
            coverage_ptr: None,
        }
    }

    #[cfg(test)]
    pub(super) fn allocate(
        &self,
        coverage: RelationCoverage,
    ) -> Result<Arc<SharedWitnessGap>, MemoryBudgetExceeded> {
        let heap_bytes = coverage.retained_heap_bytes();
        self.allocate_with(heap_bytes, || coverage)
    }

    fn allocate_with(
        &self,
        heap_bound: usize,
        build: impl FnOnce() -> RelationCoverage,
    ) -> Result<Arc<SharedWitnessGap>, MemoryBudgetExceeded> {
        let header = ARC_INNER_HEADER_BYTES + size_of::<SharedWitnessGap>();
        let mut reservation = MemoryReservation::new(Arc::clone(&self.budget));
        reservation.reserve(header.saturating_add(heap_bound))?;
        let coverage = build();
        self.wrap_reserved(coverage, reservation)
    }

    fn wrap_reserved(
        &self,
        coverage: RelationCoverage,
        mut reservation: MemoryReservation,
    ) -> Result<Arc<SharedWitnessGap>, MemoryBudgetExceeded> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let actual =
            ARC_INNER_HEADER_BYTES + size_of::<SharedWitnessGap>() + coverage.retained_heap_bytes();
        if actual > reservation.bytes() {
            reservation.reserve(actual - reservation.bytes())?;
        } else {
            reservation.release(reservation.bytes() - actual);
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        assert_ne!(id, u64::MAX, "witness gap identity exhausted");
        Ok(Arc::new(SharedWitnessGap {
            id,
            coverage,
            _reservation: reservation,
        }))
    }

    pub(super) fn meet(
        &mut self,
        left: Option<Arc<SharedWitnessGap>>,
        right: Option<Arc<SharedWitnessGap>>,
    ) -> Result<Option<Arc<SharedWitnessGap>>, MemoryBudgetExceeded> {
        let (left, right) = match (left, right) {
            (Some(left), Some(right)) => (left, right),
            (left, right) => return Ok(left.or(right)),
        };
        if Arc::ptr_eq(&left, &right) || left.coverage.absorbs(&right.coverage) {
            return Ok(Some(left));
        }
        if right.coverage.absorbs(&left.coverage) {
            return Ok(Some(right));
        }
        let key = (left.id.min(right.id), left.id.max(right.id));
        if let Some(gap) = self.pairs.get(&key) {
            return Ok(Some(Arc::clone(gap)));
        }
        let bound = left.coverage.meet_heap_bound(&right.coverage);
        let gap =
            self.allocate_with(bound, || left.coverage.clone().meet(right.coverage.clone()))?;
        insert_reserved_map(
            &mut self.pairs,
            &mut self.pairs_reservation,
            key,
            Arc::clone(&gap),
        )?;
        Ok(Some(gap))
    }

    pub(super) fn fold_uncached<'b>(
        &self,
        first: Option<Arc<SharedWitnessGap>>,
        inputs: impl IntoIterator<Item = Option<GapInput<'b>>>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<(Option<Arc<SharedWitnessGap>>, bool), WitnessGapError> {
        let mut accumulator = first.map_or(FoldAcc::Empty, FoldAcc::Shared);
        let mut scratch = MemoryReservation::new(Arc::clone(&self.budget));
        let header = ARC_INNER_HEADER_BYTES + size_of::<SharedWitnessGap>();
        for next in inputs {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(WitnessGapError::Cancelled);
            }
            let Some(next) = next else { continue };
            let Some(current) = accumulator.coverage() else {
                match next {
                    GapInput::Shared(gap) => {
                        accumulator = FoldAcc::Shared(Arc::clone(gap));
                    }
                    GapInput::Borrowed(coverage) => {
                        scratch.reserve(header.saturating_add(coverage.retained_heap_bytes()))?;
                        accumulator = FoldAcc::Owned(coverage.clone());
                    }
                }
                continue;
            };
            if current.absorbs(next.coverage()) {
                continue;
            }
            if next.coverage().absorbs(current) {
                match next {
                    GapInput::Shared(gap) => {
                        drop(accumulator);
                        scratch.release_all();
                        accumulator = FoldAcc::Shared(Arc::clone(gap));
                    }
                    GapInput::Borrowed(coverage) => {
                        drop(accumulator);
                        let retained = header.saturating_add(coverage.retained_heap_bytes());
                        if retained > scratch.bytes() {
                            scratch.reserve(retained - scratch.bytes())?;
                        }
                        let coverage = coverage.clone();
                        scratch.release(scratch.bytes() - retained);
                        accumulator = FoldAcc::Owned(coverage);
                    }
                }
                continue;
            }
            let bound = header.saturating_add(current.meet_heap_bound(next.coverage()));
            if bound > scratch.bytes() {
                scratch.reserve(bound - scratch.bytes())?;
            }
            let left = match std::mem::replace(&mut accumulator, FoldAcc::Empty) {
                FoldAcc::Shared(gap) => gap.coverage.clone(),
                FoldAcc::Owned(coverage) => coverage,
                FoldAcc::Empty => unreachable!("current coverage exists"),
            };
            let merged = left.meet(next.coverage().clone());
            let retained = header.saturating_add(merged.retained_heap_bytes());
            if retained > scratch.bytes() {
                scratch.reserve(retained - scratch.bytes())?;
            } else {
                scratch.release(scratch.bytes() - retained);
            }
            accumulator = FoldAcc::Owned(merged);
        }
        match accumulator {
            FoldAcc::Empty => Ok((None, false)),
            FoldAcc::Shared(gap) => Ok((Some(gap), false)),
            FoldAcc::Owned(coverage) => Ok((Some(self.wrap_reserved(coverage, scratch)?), true)),
        }
    }

    pub(super) fn meet_folded(
        &mut self,
        folded: Option<Arc<SharedWitnessGap>>,
        fresh: bool,
        extra: &Arc<SharedWitnessGap>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Option<Arc<SharedWitnessGap>>, WitnessGapError> {
        if fresh {
            self.fold_uncached(folded, [Some(GapInput::Shared(extra))], cancellation)
                .map(|(gap, _)| gap)
        } else {
            self.meet(folded, Some(Arc::clone(extra)))
                .map_err(WitnessGapError::from)
        }
    }

    pub(super) fn effective(
        &mut self,
        coverage: &'a FilePartitionedCoverage,
        file: Option<&str>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<Arc<SharedWitnessGap>, WitnessGapError> {
        let coverage_ptr = std::ptr::from_ref(coverage);
        if let Some(expected) = self.coverage_ptr {
            debug_assert_eq!(
                expected, coverage_ptr,
                "one witness gap memo cannot mix file coverage owners"
            );
        } else {
            self.coverage_ptr = Some(coverage_ptr);
        }
        if let Some(file) = file {
            if let Some(local) = coverage.local_for_file(file) {
                let global = coverage.global();
                if !global.absorbs(local) {
                    if cancellation.is_some_and(CancellationToken::is_cancelled) {
                        return Err(WitnessGapError::Cancelled);
                    }
                    if let Some(gap) = self.locals.get(&LocalCoverageKey(local)) {
                        return Ok(Arc::clone(gap));
                    }
                    let local_absorbs = local.absorbs(global);
                    let bound = if local_absorbs {
                        local.retained_heap_bytes()
                    } else {
                        global.meet_heap_bound(local)
                    };
                    let gap = self.allocate_with(bound, || {
                        if local_absorbs {
                            local.clone()
                        } else {
                            global.clone().meet(local.clone())
                        }
                    })?;
                    insert_reserved_map(
                        &mut self.locals,
                        &mut self.locals_reservation,
                        LocalCoverageKey(local),
                        Arc::clone(&gap),
                    )?;
                    return Ok(gap);
                }
            }
            if let Some(gap) = &self.global {
                return Ok(Arc::clone(gap));
            }
            let gap = self.allocate_with(coverage.global().retained_heap_bytes(), || {
                coverage.global().clone()
            })?;
            self.global = Some(Arc::clone(&gap));
            return Ok(gap);
        }
        if let Some(gap) = &self.unknown {
            return Ok(Arc::clone(gap));
        }
        let global = if let Some(gap) = &self.global {
            Arc::clone(gap)
        } else {
            let gap = self.allocate_with(coverage.global().retained_heap_bytes(), || {
                coverage.global().clone()
            })?;
            self.global = Some(Arc::clone(&gap));
            gap
        };
        let gap = self
            .fold_uncached(
                Some(global),
                coverage
                    .local_coverages()
                    .map(|local| Some(GapInput::Borrowed(local))),
                cancellation,
            )?
            .0
            .expect("global coverage exists");
        self.unknown = Some(Arc::clone(&gap));
        Ok(gap)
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
        + tuple.may_evidence.handle_bytes()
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
    evaluate_plan_ir_with_owner_inputs(
        plan,
        inputs,
        cancellation,
        memory_budget,
        file_inputs,
        None,
        MayEvidencePolicy::WithholdAsObligation,
    )
}

pub(crate) fn evaluate_plan_ir_with_owner_inputs(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    cancellation: Option<&CancellationToken>,
    memory_budget: Arc<ExecutionMemoryBudget>,
    file_inputs: Option<&HashMap<&str, FilePartitionedInput<'_>>>,
    owner_proof: Option<&OwnerJoinProof>,
    may_evidence: MayEvidencePolicy,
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
        may_evidence,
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
                violation_reason_reservation: ViolationReasonReservation::default(),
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

    let mut last_assertion_use = vec![None; plan.relations.len()];
    for (assertion_index, assertion) in plan.assertions.iter().enumerate() {
        last_assertion_use[assertion.relation.index()] = Some(assertion_index);
    }

    let mut violations = Vec::new();
    let mut violation_reason_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut violation_reason_budget_refused = false;
    let mut obligations = Obligations::default();
    let mut vacuous_assertions = Vec::new();
    for (assertion_index, assertion) in plan.assertions.iter().enumerate() {
        state.check_cancelled()?;
        let Some(Some(relation)) = relations.get(assertion.relation.index()) else {
            return Err(RelationalAssertionEvaluationError::MissingAggregate {
                group: assertion.group.as_str().to_string(),
                aggregate: assertion.aggregate.as_str().to_string(),
            });
        };
        let IrRelationOp::Group { by, aggregates, .. } = &plan
            .relation(assertion.relation)
            .ok_or_else(|| RelationalAssertionEvaluationError::MissingAggregate {
                group: assertion.group.as_str().to_owned(),
                aggregate: assertion.aggregate.as_str().to_owned(),
            })?
            .op
        else {
            return Err(RelationalAssertionEvaluationError::MissingAggregate {
                group: assertion.group.as_str().to_string(),
                aggregate: assertion.aggregate.as_str().to_string(),
            });
        };
        let aggregate = assertion_aggregate(plan, assertion)?;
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
            } else if !pure_range_invariant(assertion.cardinality, aggregate) {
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
            let aggregate_entry = relation.aggregate_evidence(tuple_index, aggregate_index);
            let may_reasons =
                aggregate_entry.map_or(&tuple.may_evidence, |entry| &entry.may_evidence);
            let definite_lower =
                aggregate_entry.and_then(|entry| entry.definite_lower_bound.as_ref());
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

            let mut selected_world = None;
            match settle_assertion(
                assertion.cardinality,
                aggregate,
                actual,
                may_reasons.has_may() || aggregate_entry.is_some_and(|entry| entry.has_may),
                tuple.witness_sound,
                definite_lower
                    .filter(|_| {
                        exhaustive
                            || !matches!(aggregate.op, IrAggregateOp::All | IrAggregateOp::Min)
                    })
                    .map(|(value, _)| *value),
                state.may_evidence,
                aggregate_entry,
                exhaustive,
                !exhaustive
                    && verdict_obligation(assertion, aggregates, true, exhaustive, actual)
                        .is_some(),
                !exhaustive
                    && aggregate_entry
                        .and_then(|entry| entry.all_world.as_ref())
                        .is_some_and(|world| {
                            verdict_obligation(
                                assertion,
                                aggregates,
                                true,
                                exhaustive,
                                world.actual,
                            )
                            .is_some()
                        }),
                assertion.declared_inconclusive.is_some(),
                may_reasons,
            ) {
                MaySettlement::CertainPass => continue,
                MaySettlement::DefiniteLowerViolation(definite_actual) => {
                    if publish_declared_obligation(&mut obligations, assertion, &key, true) {
                        continue;
                    }
                    let (_, representatives) = definite_lower.ok_or_else(|| {
                        RelationalAssertionEvaluationError::InvalidPlan {
                            message: "settled lower bound is unavailable".to_owned(),
                        }
                    })?;
                    violations.push(RelationalAssertionViolation {
                        assertion: assertion.id.clone(),
                        group: assertion.group.clone(),
                        key,
                        actual: definite_actual,
                        is_lower_bound: true,
                        certainty: FindingCertainty::Definite,
                        representatives: representatives.clone(),
                    });
                    continue;
                }
                cause @ (MaySettlement::UnprovenPass | MaySettlement::NoCoherentWitness) => {
                    let cause = match cause {
                        MaySettlement::UnprovenPass => MayObligationCause::UnprovenPass,
                        MaySettlement::NoCoherentWitness => MayObligationCause::NoCoherentWitness,
                        _ => unreachable!(),
                    };
                    obligations.push(
                        RelationalObligation::new(
                            assertion.id.clone(),
                            RelationalObligationKind::MayProofIncomplete,
                            assertion.group.clone(),
                            key,
                            relation.coverage.partition().clone(),
                            vec![PolicyIncompleteReason::MayProofIncomplete],
                        )
                        .with_may_cause(cause),
                    );
                    continue;
                }
                MaySettlement::World(world) => selected_world = Some(world),
                MaySettlement::Legacy => {}
            }
            let selected = selected_world.and_then(|world| {
                aggregate_entry.and_then(|entry| match world {
                    NamedWorld::All => entry.all_world.as_ref(),
                    NamedWorld::None => entry.none_world.as_ref(),
                })
            });
            let actual = selected.map_or(actual, |world| world.actual);
            let may_reasons = match (selected_world, selected) {
                (Some(world), Some(entry)) => selected_world_may_evidence(
                    assertion.cardinality,
                    aggregate,
                    world,
                    entry,
                    may_reasons,
                ),
                _ => may_reasons,
            };
            let satisfied = cardinality_satisfied_by(assertion.cardinality, actual);
            let (witnessed, may_blocked) =
                evidence_is_witnessed(tuple.witness_sound, may_reasons, state.may_evidence);

            if let Some(mut kind) =
                verdict_obligation(assertion, aggregates, witnessed, exhaustive, actual)
            {
                if may_blocked && exhaustive {
                    kind = RelationalObligationKind::VerdictRequiresWitnessedRows;
                }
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
                let (mut reasons, partition) = match kind {
                    RelationalObligationKind::MayProofIncomplete => {
                        unreachable!("may proof obligations are emitted directly")
                    }
                    RelationalObligationKind::DeclaredInconclusive => {
                        unreachable!("declarations are published after settlement")
                    }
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
                if may_blocked {
                    reasons.push(PolicyIncompleteReason::CapabilityIncomplete);
                }
                let mut obligation = RelationalObligation::new(
                    assertion.id.clone(),
                    kind,
                    assertion.group.clone(),
                    key,
                    partition,
                    reasons,
                );
                if may_blocked {
                    obligation = obligation.with_may_evidence_withheld();
                }
                obligations.push(obligation);
                continue;
            }
            if satisfied {
                continue;
            }
            if publish_declared_obligation(
                &mut obligations,
                assertion,
                &key,
                may_reasons.is_definite(),
            ) {
                continue;
            }
            if let Some(cause) = may_reasons.publication_failure() {
                obligations.push(
                    RelationalObligation::new(
                        assertion.id.clone(),
                        RelationalObligationKind::MayProofIncomplete,
                        assertion.group.clone(),
                        key,
                        relation.coverage.partition().clone(),
                        vec![PolicyIncompleteReason::MayProofIncomplete],
                    )
                    .with_may_cause(cause),
                );
                continue;
            }
            let certainty = if may_reasons.is_definite() {
                FindingCertainty::Definite
            } else {
                assert_eq!(
                    state.may_evidence,
                    MayEvidencePolicy::PublishAsPossible,
                    "relational assertion evaluation must withhold explicit may evidence unless PublishAsPossible is active"
                );
                let reason_bytes = may_reasons.finding_reason_bytes();
                if violation_reason_reservation.reserve(reason_bytes).is_err() {
                    violation_reason_budget_refused = true;
                    obligations.push(RelationalObligation::new(
                        assertion.id.clone(),
                        RelationalObligationKind::VerdictRequiresWitnessedRows,
                        assertion.group.clone(),
                        key,
                        relation
                            .coverage
                            .partition()
                            .clone()
                            .union(relation.witness_partition.clone()),
                        vec![PolicyIncompleteReason::ExecutionMemoryBudget],
                    ));
                    continue;
                }
                let mut reasons = may_reasons.to_finding_reasons();
                reasons.sort();
                reasons.dedup();
                match FindingCertainty::possible(reasons) {
                    Ok(certainty) => certainty,
                    Err(_) => {
                        violation_reason_reservation.release(reason_bytes);
                        obligations.push(
                            RelationalObligation::new(
                                assertion.id.clone(),
                                RelationalObligationKind::MayProofIncomplete,
                                assertion.group.clone(),
                                key,
                                relation.coverage.partition().clone(),
                                vec![PolicyIncompleteReason::MayProofIncomplete],
                            )
                            .with_may_cause(MayObligationCause::UnrepresentableReason),
                        );
                        continue;
                    }
                }
            };
            let representatives = selected
                .map(|world| world.contributors.clone())
                .unwrap_or_else(|| {
                    aggregate_entry
                        .map(|entry| entry.contributors.clone())
                        .unwrap_or_else(|| tuple.contributors.clone())
                });
            violations.push(RelationalAssertionViolation {
                assertion: assertion.id.clone(),
                group: assertion.group.clone(),
                key,
                actual,
                is_lower_bound: false,
                certainty,
                representatives,
            });
        }
        if last_assertion_use[assertion.relation.index()] == Some(assertion_index) {
            relations[assertion.relation.index()] = None;
        }
    }

    state.memory_budget_refused |= violation_reason_budget_refused;
    state.check_cancelled()?;
    let exhaustive = inputs.iter().all(|input| input.coverage.is_exhaustive())
        && evaluated_exhaustively
        && !state.limit_exceeded
        && !state.memory_budget_refused;
    let mut incomplete_reasons = inputs
        .iter()
        .flat_map(|input| input.coverage.incomplete_reasons())
        .chain(evaluated_reasons)
        .chain(obligations.truncated_reasons)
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
        violation_reason_reservation: ViolationReasonReservation::new(violation_reason_reservation),
    })
}

fn assertion_aggregate<'a>(
    plan: &'a RelationalPlanIr,
    assertion: &super::ir::IrAssertion,
) -> EvalResult<&'a IrAggregate> {
    let missing = || RelationalAssertionEvaluationError::MissingAggregate {
        group: assertion.group.as_str().to_owned(),
        aggregate: assertion.aggregate.as_str().to_owned(),
    };
    let relation = plan.relation(assertion.relation).ok_or_else(missing)?;
    let IrRelationOp::Group { aggregates, .. } = &relation.op else {
        return Err(missing());
    };
    aggregates
        .iter()
        .find(|aggregate| aggregate.output == assertion.column)
        .ok_or_else(missing)
}

/// The proof requirement is shared by ordinary assertion evaluation and
/// candidate replay; neither adapter invents its own absence verdict rules.
fn verdict_obligation(
    assertion: &super::ir::IrAssertion,
    aggregates: &[IrAggregate],
    witnessed: bool,
    exhaustive: bool,
    actual: u64,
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
    let absence = if cardinality_satisfied_by(assertion.cardinality, actual) {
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
const fn exceeds_upper_bound(cardinality: AssertCardinality, actual: u64) -> bool {
    match cardinality {
        AssertCardinality::AtMost(bound) | AssertCardinality::Exactly(bound) => {
            actual > bound as u64
        }
        AssertCardinality::AtLeast(_) => false,
    }
}

fn publish_declared_obligation(
    obligations: &mut Obligations,
    assertion: &super::ir::IrAssertion,
    key: &[Option<RowScalar>],
    definite: bool,
) -> bool {
    if assertion.declared_inconclusive.is_none() {
        return false;
    }
    let mut obligation = RelationalObligation::new(
        assertion.id.clone(),
        RelationalObligationKind::DeclaredInconclusive,
        assertion.group.clone(),
        key.to_vec(),
        CoveragePartition::query_scope(),
        vec![PolicyIncompleteReason::DeclaredInconclusive],
    );
    obligation.declared_certainty = Some(if definite {
        brokk_bifrost_policy_api::PolicyObligationCertainty::Definite
    } else {
        brokk_bifrost_policy_api::PolicyObligationCertainty::Possible
    });
    obligations.push(obligation);
    true
}

#[derive(Debug, Default)]
struct Obligations {
    retained: Vec<RelationalObligation>,
    truncated: bool,
    omitted: u64,
    truncated_reasons: BTreeSet<PolicyIncompleteReason>,
}

impl Obligations {
    fn push(&mut self, obligation: RelationalObligation) {
        if self.retained.len() == MAX_RETAINED_RELATIONAL_OBLIGATIONS {
            self.truncated = true;
            self.omitted = self.omitted.saturating_add(1);
            self.truncated_reasons.extend(obligation.reasons);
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
    may_evidence: MayEvidencePolicy,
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
        .ok_or_else(|| invalid_plan("relation is unavailable"))?;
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
                let mut candidate = MemoryReservation::new(Arc::clone(&state.memory_budget));
                if candidate
                    .reserve(tuple.may_evidence.handle_bytes())
                    .is_err()
                {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break;
                }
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
                    in_all_world: tuple.in_all_world,
                    in_none_world: tuple.in_none_world,
                    witness_sound: tuple.witness_sound,
                    witness_gap: tuple.witness_gap.clone(),
                    may_evidence: tuple.may_evidence.clone(),
                    owner_exhaustive: tuple.owner_exhaustive,
                };
                candidate.release(
                    candidate
                        .bytes()
                        .saturating_sub(projected.may_evidence.handle_bytes()),
                );
                let handle_charge = candidate.bytes();
                if candidate
                    .reserve(eval_tuple_bytes(&projected).saturating_sub(handle_charge))
                    .is_err()
                {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break;
                }
                candidate.take_into(&mut reservation);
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
                aggregate_evidence: None,
            })
        }
        IrRelationOp::Filter { input, predicates } => {
            let source = input_relation(*input)?;
            let schema = &plan
                .relation(*input)
                .ok_or_else(|| invalid_plan("filter input is unavailable"))?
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
                    plan.relation(*input)
                        .ok_or_else(|| invalid_plan("filter input is unavailable"))?
                        .op,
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
                    let mut candidate = MemoryReservation::new(Arc::clone(&state.memory_budget));
                    if candidate.reserve(eval_tuple_bytes(tuple)).is_err() {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break;
                    }
                    let mut tuple = tuple.clone();
                    candidate.release(candidate.bytes().saturating_sub(eval_tuple_bytes(&tuple)));
                    tuple.witness_sound &= !grouped_incomplete;
                    candidate.take_into(&mut reservation);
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
                aggregate_evidence: None,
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
        .ok_or_else(|| invalid_plan("relation is unavailable"))?;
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
        let mut candidate_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
        let Ok(may_evidence) = row_may_evidence(
            item,
            undecided_selections,
            state.may_evidence,
            &state.memory_budget,
            &mut candidate_reservation,
        ) else {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break;
        };
        let evidence_bytes = candidate_reservation.bytes();
        let tuple = EvalTuple {
            row_file,
            values,
            scopes,
            contributors: vec![vec![RelationalViolationRow {
                binding: binding.clone(),
                row,
            }]],
            in_all_world: true,
            in_none_world: may_evidence.is_definite(),
            witness_sound: true,
            witness_gap: None,
            may_evidence,
            owner_exhaustive: None,
        };
        if candidate_reservation
            .reserve(eval_tuple_bytes(&tuple).saturating_sub(evidence_bytes))
            .is_err()
        {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break;
        }
        candidate_reservation.take_into(&mut reservation);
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
        aggregate_evidence: None,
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
    } = &plan
        .relation(relation_id)
        .ok_or_else(|| invalid_plan("join is unavailable"))?
        .op
    else {
        unreachable!()
    };
    let left_schema = &plan
        .relation(*left_id)
        .ok_or_else(|| invalid_plan("left input is unavailable"))?
        .schema;
    let right_schema = &plan
        .relation(*right_id)
        .ok_or_else(|| invalid_plan("right input is unavailable"))?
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
    #[derive(Default)]
    struct JoinBucket<'a> {
        rows: Vec<&'a EvalTuple>,
        has_decisive: bool,
        any_a_sound: bool,
        any_n_sound: bool,
        has_unsound: bool,
        has_may: bool,
        summarized: bool,
        may: Option<Arc<SharedMayEvidence>>,
        gap: Option<Arc<SharedWitnessGap>>,
    }
    let mut right_index: HashMap<Vec<ScopedValue>, JoinBucket<'_>> = HashMap::new();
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
                join_key_bytes(entry.key()) + size_of::<(Vec<ScopedValue>, JoinBucket<'_>)>()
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
                aggregate_evidence: None,
            });
        }
        let bucket = entry.or_default();
        bucket.has_decisive |= is_decisive_blocker(right_tuple);
        bucket.any_a_sound |= right_tuple.witness_sound && right_tuple.in_all_world;
        bucket.any_n_sound |= right_tuple.witness_sound && right_tuple.in_none_world;
        bucket.has_unsound |= !right_tuple.witness_sound;
        bucket.has_may |= right_tuple.may_evidence.has_may();
        bucket.rows.push(right_tuple);
    }

    let mut summary_scratch = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut gap_memo = WitnessGapMemo::new(&state.memory_budget);
    let mut right_witness_gap: Option<Arc<SharedWitnessGap>> = None;
    let mut joined_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut join_scratch_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
    let mut joined = Vec::new();
    let mut owner_gaps: [Option<Arc<SharedWitnessGap>>; 4] = [None, None, None, None];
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
        let mut matches = right_index.get_mut(&key);
        let matched = matches.is_some();
        if let Some(matches) = matches.as_deref().map(|bucket| &bucket.rows)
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
                let mut candidate_reservation =
                    MemoryReservation::new(Arc::clone(&state.memory_budget));
                let Ok(may_reasons) = try_merge_may_evidence(
                    [tuple, *right_tuple],
                    &mut candidate_reservation,
                    &mut join_scratch_reservation,
                    state.may_evidence,
                    state.cancellation,
                ) else {
                    state.check_cancelled()?;
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                };
                let may_reasons_reserved = candidate_reservation.bytes();
                let Ok(witness_gap) =
                    gap_memo.meet(tuple.witness_gap.clone(), right_tuple.witness_gap.clone())
                else {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                };
                let joined_tuple = EvalTuple {
                    row_file: (tuple.row_file == right_tuple.row_file)
                        .then(|| tuple.row_file.clone())
                        .flatten(),
                    values,
                    scopes,
                    contributors: vec![rows],
                    in_all_world: tuple.in_all_world && right_tuple.in_all_world,
                    in_none_world: tuple.in_none_world && right_tuple.in_none_world,
                    witness_sound: tuple.witness_sound && right_tuple.witness_sound,
                    witness_gap,
                    may_evidence: may_reasons,
                    owner_exhaustive: None,
                };
                if candidate_reservation
                    .reserve(eval_tuple_bytes(&joined_tuple).saturating_sub(may_reasons_reserved))
                    .is_err()
                {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                }
                candidate_reservation.take_into(&mut joined_reservation);
                joined.push(joined_tuple);
            }
        }
        let retain = match kind {
            IrJoinKind::Inner => false,
            IrJoinKind::Left | IrJoinKind::Anti => {
                !matches.as_deref().is_some_and(|bucket| bucket.has_decisive)
            }
            IrJoinKind::Semi => matched,
        };
        if retain {
            if let Some(bucket) = matches.as_deref_mut()
                && !bucket.has_decisive
                && !bucket.summarized
            {
                let summary = (|| -> Result<(), WitnessGapError> {
                    let mut reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
                    reservation.reserve(if bucket.has_may {
                        ARC_INNER_HEADER_BYTES + size_of::<SharedMayEvidence>()
                    } else {
                        0
                    })?;
                    let evidence = try_merge_may_evidence(
                        bucket.rows.iter().copied(),
                        &mut reservation,
                        &mut summary_scratch,
                        state.may_evidence,
                        state.cancellation,
                    )?;
                    if evidence.has_may() {
                        bucket.may = Some(Arc::new(SharedMayEvidence {
                            evidence,
                            _reservation: reservation,
                        }));
                    }
                    if bucket.has_unsound {
                        let (gap, _) = gap_memo.fold_uncached(
                            None,
                            bucket
                                .rows
                                .iter()
                                .map(|row| row.witness_gap.as_ref().map(GapInput::Shared)),
                            state.cancellation,
                        )?;
                        bucket.gap = gap;
                        if right.file_partitioned.is_none() && !right.witness_reasons.is_empty() {
                            let shared = if let Some(gap) = &right_witness_gap {
                                Arc::clone(gap)
                            } else {
                                let bound = right
                                    .witness_partition
                                    .retained_heap_bytes()
                                    .saturating_add(
                                        right
                                            .witness_reasons
                                            .len()
                                            .saturating_mul(size_of::<PolicyIncompleteReason>()),
                                    );
                                let gap = gap_memo.allocate_with(bound, || {
                                    RelationCoverage::incomplete(right.witness_reasons.clone())
                                        .in_partition(right.witness_partition.clone())
                                })?;
                                right_witness_gap = Some(Arc::clone(&gap));
                                gap
                            };
                            bucket.gap = gap_memo.meet(bucket.gap.clone(), Some(shared))?;
                        }
                    }
                    bucket.summarized = true;
                    Ok(())
                })();
                match summary {
                    Ok(()) => {}
                    Err(WitnessGapError::Cancelled) => {
                        return Err(RelationalAssertionEvaluationError::Cancelled);
                    }
                    Err(WitnessGapError::Memory) => {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'left;
                    }
                }
            }
            let matches = matches.as_deref();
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
            if let Some(bucket) = matches
                && bucket.has_unsound
                && !bucket.has_decisive
            {
                witness_sound = false;
                let Ok(gap) = gap_memo.meet(witness_gap, bucket.gap.clone()) else {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                };
                witness_gap = gap;
            }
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
                        let owner_gap_index = usize::from(state.relation_wide_limit_exceeded)
                            | (usize::from(state.memory_budget_refused) << 1);
                        let shared = if let Some(gap) = &owner_gaps[owner_gap_index] {
                            Arc::clone(gap)
                        } else {
                            let extras = usize::from(!right_unknown.is_empty())
                                + usize::from(state.relation_wide_limit_exceeded)
                                + usize::from(state.memory_budget_refused);
                            let bound = if extras == 0 {
                                right_coverage.retained_heap_bytes()
                            } else {
                                right_coverage.meet_reasons_heap_bound(extras)
                            };
                            let Ok(gap) = gap_memo.allocate_with(bound, || {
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
                                gap
                            }) else {
                                coverage = state
                                    .truncate_relation_for_memory(coverage, &mut file_partitioned);
                                break 'left;
                            };
                            owner_gaps[owner_gap_index] = Some(Arc::clone(&gap));
                            gap
                        };
                        let Ok(merged) = gap_memo.meet(witness_gap, Some(shared)) else {
                            coverage =
                                state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                            break 'left;
                        };
                        witness_gap = merged;
                    }
                } else if let Some(right_file_coverage) = right_partitioned
                    .as_ref()
                    .and_then(|partitioned| partitioned.file_coverage.as_ref())
                {
                    let file = tuple.row_file.as_deref();
                    if !right_file_coverage.file_is_exhaustive(file) {
                        witness_sound = false;
                        let shared =
                            match gap_memo.effective(right_file_coverage, file, state.cancellation)
                            {
                                Ok(shared) => shared,
                                Err(WitnessGapError::Memory) => {
                                    coverage = state.truncate_relation_for_memory(
                                        coverage,
                                        &mut file_partitioned,
                                    );
                                    break 'left;
                                }
                                Err(WitnessGapError::Cancelled) => {
                                    return Err(RelationalAssertionEvaluationError::Cancelled);
                                }
                            };
                        let Ok(merged) = gap_memo.meet(witness_gap, Some(shared)) else {
                            coverage =
                                state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                            break 'left;
                        };
                        witness_gap = merged;
                    }
                } else {
                    witness_sound &= right_is_exhaustive;
                }
            }
            let mut candidate_reservation =
                MemoryReservation::new(Arc::clone(&state.memory_budget));
            let bucket_may = matches
                .filter(|bucket| !bucket.has_decisive)
                .and_then(|bucket| bucket.may.as_ref());
            let may_reasons = if tuple.may_evidence.is_definite() {
                bucket_may.map_or(MayEvidence::Definite, |may| {
                    MayEvidence::Shared(Arc::clone(may))
                })
            } else if let Some(may) = bucket_may {
                let Ok(reasons) = try_merge_may_evidence_refs(
                    [&tuple.may_evidence, &may.evidence],
                    &mut candidate_reservation,
                    &mut join_scratch_reservation,
                    state.may_evidence,
                    state.cancellation,
                ) else {
                    state.check_cancelled()?;
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                };
                reasons
            } else {
                let Ok(reasons) = try_merge_may_evidence(
                    std::iter::once(tuple),
                    &mut candidate_reservation,
                    &mut join_scratch_reservation,
                    state.may_evidence,
                    state.cancellation,
                ) else {
                    state.check_cancelled()?;
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'left;
                };
                reasons
            };
            let may_reasons_reserved = candidate_reservation.bytes();
            let joined_tuple = EvalTuple {
                row_file: tuple.row_file.clone(),
                values,
                scopes,
                contributors: tuple.contributors.clone(),
                may_evidence: may_reasons,
                in_all_world: tuple.in_all_world
                    && match kind {
                        IrJoinKind::Semi => matches.is_some_and(|bucket| bucket.any_a_sound),
                        IrJoinKind::Anti | IrJoinKind::Left => {
                            !matches.is_some_and(|bucket| bucket.any_a_sound)
                        }
                        IrJoinKind::Inner => unreachable!(),
                    },
                in_none_world: tuple.in_none_world
                    && match kind {
                        IrJoinKind::Semi => matches.is_some_and(|bucket| bucket.any_n_sound),
                        IrJoinKind::Anti | IrJoinKind::Left => {
                            !matches.is_some_and(|bucket| bucket.any_n_sound)
                        }
                        IrJoinKind::Inner => unreachable!(),
                    },
                witness_sound,
                witness_gap,
                owner_exhaustive: None,
            };
            if candidate_reservation
                .reserve(eval_tuple_bytes(&joined_tuple).saturating_sub(may_reasons_reserved))
                .is_err()
            {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'left;
            }
            candidate_reservation.take_into(&mut joined_reservation);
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
        aggregate_evidence: None,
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
    } = &plan
        .relation(relation_id)
        .ok_or_else(|| invalid_plan("group is unavailable"))?
        .op
    else {
        unreachable!()
    };
    let schema = &plan
        .relation(*input_id)
        .ok_or_else(|| invalid_plan("group input is unavailable"))?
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
    let mut witness_partition = input.witness_partition.clone();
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
    let nonterminal = plan
        .relations
        .iter()
        .any(|relation| relation.op.inputs().contains(&relation_id));
    let retain_tuple_evidence = group_needs_tuple_evidence(plan, relation_id, by.len(), &layout);
    let asserted_aggregates = aggregates
        .iter()
        .map(|aggregate| {
            plan.assertions.iter().any(|assertion| {
                assertion.relation == relation_id && assertion.column == aggregate.output
            })
        })
        .collect::<Vec<_>>();
    let any_asserted_aggregate = asserted_aggregates.iter().any(|&asserted| asserted);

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
    let mut aggregate_evidence = Vec::new();
    let mut gap_memo = WitnessGapMemo::new(&state.memory_budget);
    let mut extra_gaps: [Option<Arc<SharedWitnessGap>>; 4] = [None, None, None, None];
    'groups: for (key, rows) in grouped {
        state.check_cancelled()?;
        let mut group_reservation = MemoryReservation::new(Arc::clone(&state.memory_budget));
        if any_asserted_aggregate {
            let per_aggregate_header_bytes = size_of::<Vec<AggregateEvidence>>()
                + aggregates.len() * size_of::<AggregateEvidence>();
            if group_reservation
                .reserve(per_aggregate_header_bytes)
                .is_err()
            {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'groups;
            }
        }
        let key_bytes = join_key_bytes(&key);
        let (mut values, mut scopes): (Vec<_>, Vec<_>) = key.into_iter().unzip();
        scopes.extend(aggregates.iter().map(|_| None));
        let mut per_aggregate = if any_asserted_aggregate {
            Vec::with_capacity(aggregates.len())
        } else {
            Vec::new()
        };
        for (aggregate_index, aggregate) in aggregates.iter().enumerate() {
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
                state.check_cancelled()?;
                if predicates_match(input, tuple, &aggregate.predicates)? {
                    matching.push(*tuple);
                }
            }
            let value = match fold_matching(
                input,
                matching.iter().copied(),
                aggregate,
                &state.memory_budget,
                state.cancellation,
            ) {
                Ok(value) => value,
                Err(FoldError::Evaluation(error)) => return Err(error),
                Err(FoldError::Memory) => {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'groups;
                }
            };
            values.push(Some(RowScalar::Integer(value)));
            if !asserted_aggregates[aggregate_index] {
                if any_asserted_aggregate {
                    per_aggregate.push(AggregateEvidence::default());
                }
                continue;
            }
            // Collect contributors only from tuples that satisfied this
            // aggregate's `:where` predicates (#15250). When `:where` filters
            // out every tuple in the group (e.g. an `(at-least 1)` or
            // `(exactly 1)` violation with count 0), prefer definite group
            // tuples when any exist so a `Definite` empty-aggregate verdict
            // never reports a `may` tuple as its subject, and preserve `may`
            // reasons only when the group itself exists solely via `may` tuples.
            let (source_tuples, only_definite, agg_may_reasons) = if matching.is_empty() {
                let has_definite = rows
                    .tuples
                    .iter()
                    .any(|tuple| tuple.may_evidence.is_definite());
                let has_may = rows
                    .tuples
                    .iter()
                    .any(|tuple| !tuple.may_evidence.is_definite());
                if has_definite {
                    (rows.tuples.as_slice(), has_may, MayEvidence::Definite)
                } else {
                    let Ok(reasons) = try_merge_may_evidence(
                        rows.tuples.iter().copied(),
                        &mut group_reservation,
                        &mut fold_reservation,
                        state.may_evidence,
                        state.cancellation,
                    ) else {
                        state.check_cancelled()?;
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    };
                    (rows.tuples.as_slice(), false, reasons)
                }
            } else {
                let Ok(reasons) = try_merge_may_evidence(
                    matching.iter().copied(),
                    &mut group_reservation,
                    &mut fold_reservation,
                    state.may_evidence,
                    state.cancellation,
                ) else {
                    state.check_cancelled()?;
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'groups;
                };
                (matching.as_slice(), false, reasons)
            };
            let aggregate_rows =
                if matches!(state.may_evidence, MayEvidencePolicy::WithholdAsObligation)
                    && agg_may_reasons.has_may()
                {
                    // Withholding never emits a `Possible` violation from these
                    // rows; any definite lower-bound violation uses
                    // `definite_lower_bound`'s definite contributors instead.
                    Vec::new()
                } else {
                    let Ok(rows) = collect_contributors(
                        source_tuples
                            .iter()
                            .copied()
                            .filter(|tuple| !only_definite || is_decisive_blocker(tuple)),
                        binding_order,
                        state.limits.max_representative_tuples,
                        &mut group_reservation,
                    ) else {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    };
                    rows
                };
            let needs_definite_lower = plan.assertions.iter().any(|assertion| {
                assertion.relation == relation_id
                    && assertion.column == aggregate.output
                    && !pure_range_invariant(assertion.cardinality, aggregate)
                    && match state.may_evidence {
                        MayEvidencePolicy::WithholdAsObligation => true,
                        MayEvidencePolicy::PublishAsPossible => {
                            // A definite lower bound cannot reach k when the observed value is below it.
                            matches!(assertion.cardinality, AssertCardinality::AtLeast(k) if k > 0 && value >= k as u64)
                        }
                    }
            });
            let definite_lower_bound = if needs_definite_lower
                && agg_may_reasons.has_may()
                && !rows.truncated
                && is_monotone_non_decreasing_fold(aggregate.op)
                && matching.iter().any(|tuple| is_decisive_blocker(tuple))
            {
                let definite_value = match fold_matching(
                    input,
                    matching
                        .iter()
                        .copied()
                        .filter(|tuple| is_decisive_blocker(tuple)),
                    aggregate,
                    &state.memory_budget,
                    state.cancellation,
                ) {
                    Ok(value) => value,
                    Err(FoldError::Evaluation(error)) => return Err(error),
                    Err(FoldError::Memory) => {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    }
                };
                let needs_definite_rows = state.may_evidence
                    == MayEvidencePolicy::WithholdAsObligation
                    && plan.assertions.iter().any(|assertion| {
                        assertion.relation == relation_id
                            && assertion.column == aggregate.output
                            && exceeds_upper_bound(assertion.cardinality, definite_value)
                    });
                let definite_rows = if needs_definite_rows {
                    let Ok(rows) = collect_contributors(
                        matching
                            .iter()
                            .copied()
                            .filter(|tuple| is_decisive_blocker(tuple)),
                        binding_order,
                        state.limits.max_representative_tuples,
                        &mut group_reservation,
                    ) else {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    };
                    rows
                } else {
                    Vec::new()
                };
                Some((definite_value, definite_rows))
            } else {
                None
            };
            let assertions = plan.assertions.iter().filter(|assertion| {
                assertion.relation == relation_id
                    && assertion.column == aggregate.output
                    && !pure_range_invariant(assertion.cardinality, aggregate)
            });
            let has_may = agg_may_reasons.has_may()
                || (!rows.tuples.iter().any(|tuple| is_decisive_blocker(tuple))
                    && rows.tuples.iter().any(|tuple| tuple.may_evidence.has_may()));
            let may_settlement = has_may && !rows.truncated && assertions.clone().next().is_some();
            let need_bounds = may_settlement
                && assertions
                    .clone()
                    .any(|assertion| match assertion.cardinality {
                        AssertCardinality::AtLeast(k)
                            if is_monotone_non_decreasing_fold(aggregate.op) =>
                        {
                            value >= k as u64
                        }
                        _ => true,
                    });
            let bounds = if need_bounds {
                match universal_bounds(
                    input,
                    &matching,
                    aggregate,
                    value,
                    &state.memory_budget,
                    definite_lower_bound.as_ref().map(|(value, _)| *value),
                    state.cancellation,
                ) {
                    Ok(bounds) => Some(bounds),
                    Err(FoldError::Evaluation(error)) => return Err(error),
                    Err(FoldError::Memory) => {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    }
                }
            } else {
                None
            };
            let all_world =
                if may_settlement && state.may_evidence == MayEvidencePolicy::PublishAsPossible {
                    match world_aggregate(
                        NamedWorld::All,
                        input,
                        &rows.tuples,
                        &matching,
                        aggregate,
                        binding_order,
                        &mut group_reservation,
                        &mut fold_reservation,
                        state,
                    ) {
                        Ok(world) => world,
                        Err(FoldError::Evaluation(error)) => return Err(error),
                        Err(FoldError::Memory) => {
                            coverage =
                                state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                            break 'groups;
                        }
                    }
                } else {
                    None
                };
            let need_none = may_settlement
                && state.may_evidence == MayEvidencePolicy::PublishAsPossible
                && is_monotone_non_decreasing_fold(aggregate.op)
                && assertions.clone().any(|assertion| {
                    matches!(
                        assertion.cardinality,
                        AssertCardinality::AtMost(_) | AssertCardinality::Exactly(_)
                    ) && all_world.as_ref().is_none_or(|world| {
                        cardinality_satisfied_by(assertion.cardinality, world.actual)
                            || (assertion.declared_inconclusive.is_none()
                                && selected_world_may_evidence(
                                    assertion.cardinality,
                                    aggregate,
                                    NamedWorld::All,
                                    world,
                                    &agg_may_reasons,
                                )
                                .publication_failure()
                                .is_some())
                    })
                });
            let none_world = if need_none {
                match world_aggregate(
                    NamedWorld::None,
                    input,
                    &rows.tuples,
                    &matching,
                    aggregate,
                    binding_order,
                    &mut group_reservation,
                    &mut fold_reservation,
                    state,
                ) {
                    Ok(world) => world,
                    Err(FoldError::Evaluation(error)) => return Err(error),
                    Err(FoldError::Memory) => {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    }
                }
            } else {
                None
            };
            let definite_lower_bound = if state.may_evidence
                == MayEvidencePolicy::WithholdAsObligation
                && matches!(aggregate.op, IrAggregateOp::All | IrAggregateOp::Min)
                && rows.tuples.iter().any(|tuple| is_decisive_blocker(tuple))
                && let Some((lo, _)) = bounds
                && assertions
                    .clone()
                    .any(|assertion| exceeds_upper_bound(assertion.cardinality, lo))
            {
                let has_matching = matching.iter().any(|tuple| is_decisive_blocker(tuple));
                let source = if has_matching {
                    matching.as_slice()
                } else {
                    rows.tuples.as_slice()
                };
                let Ok(contributors) = collect_contributors(
                    source
                        .iter()
                        .copied()
                        .filter(|tuple| is_decisive_blocker(tuple)),
                    binding_order,
                    state.limits.max_representative_tuples,
                    &mut group_reservation,
                ) else {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'groups;
                };
                Some((lo, contributors))
            } else {
                definite_lower_bound
            };
            per_aggregate.push(AggregateEvidence {
                contributors: aggregate_rows,
                may_evidence: agg_may_reasons,
                definite_lower_bound,
                has_may,
                bounds,
                all_world,
                none_world,
            });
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
            let (tuple_gap, fresh) = match gap_memo.fold_uncached(
                None,
                rows.tuples
                    .iter()
                    .map(|tuple| tuple.witness_gap.as_ref().map(GapInput::Shared)),
                state.cancellation,
            ) {
                Ok(gap) => gap,
                Err(WitnessGapError::Memory) => {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'groups;
                }
                Err(WitnessGapError::Cancelled) => {
                    return Err(RelationalAssertionEvaluationError::Cancelled);
                }
            };
            let extra_index = usize::from(has_unknown_inputs || has_unproved_file)
                | (usize::from(rows.truncated) << 1);
            if extra_index == 0 {
                tuple_gap
            } else {
                let extra_gap = if let Some(gap) = &extra_gaps[extra_index] {
                    Arc::clone(gap)
                } else {
                    let bound = match extra_index {
                        1 | 2 => size_of::<PolicyIncompleteReason>(),
                        3 => RelationCoverage::single_reasons_meet_heap_bound(),
                        _ => unreachable!("two extra gap bits form an index below four"),
                    };
                    let Ok(gap) = gap_memo.allocate_with(bound, || match extra_index {
                        1 => field_unavailable_coverage(),
                        2 => RelationCoverage::row_budget(),
                        3 => field_unavailable_coverage().meet(RelationCoverage::row_budget()),
                        _ => unreachable!("two extra gap bits form an index below four"),
                    }) else {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    };
                    extra_gaps[extra_index] = Some(Arc::clone(&gap));
                    gap
                };
                let combined =
                    gap_memo.meet_folded(tuple_gap, fresh, &extra_gap, state.cancellation);
                match combined {
                    Ok(gap) => gap,
                    Err(WitnessGapError::Cancelled) => {
                        return Err(RelationalAssertionEvaluationError::Cancelled);
                    }
                    Err(WitnessGapError::Memory) => {
                        coverage =
                            state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                        break 'groups;
                    }
                }
            }
        } else {
            None
        };
        let before_tuple_contributors = group_reservation.bytes();
        let contributors = if retain_tuple_evidence {
            let Ok(contributors) = collect_contributors(
                rows.tuples.iter().copied(),
                binding_order,
                state.limits.max_representative_tuples,
                &mut group_reservation,
            ) else {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'groups;
            };
            contributors
        } else {
            Vec::new()
        };
        let tuple_contributors_reserved = group_reservation.bytes() - before_tuple_contributors;
        let before_tuple_may_reasons = group_reservation.bytes();
        let may_reasons = if retain_tuple_evidence {
            let Ok(reasons) = try_merge_may_evidence(
                rows.tuples.iter().copied(),
                &mut group_reservation,
                &mut scratch_reservation,
                state.may_evidence,
                state.cancellation,
            ) else {
                state.check_cancelled()?;
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'groups;
            };
            reasons
        } else {
            MayEvidence::Definite
        };
        let tuple_may_reasons_reserved = group_reservation.bytes() - before_tuple_may_reasons;
        let input_file_coverage = input
            .file_partitioned
            .as_ref()
            .and_then(|partitioned| partitioned.file_coverage.as_ref());
        let input_exhaustive = input_file_coverage.map_or_else(
            || input.coverage.is_exhaustive(),
            |coverage| coverage.file_is_exhaustive(row_file.as_deref()),
        );
        let uncertain_group = nonterminal
            && (!witness_sound
                || rows.truncated
                || !input_exhaustive
                || rows
                    .tuples
                    .iter()
                    .any(|tuple| !tuple.may_evidence.is_definite()));
        let (witness_sound, witness_gap) = if uncertain_group {
            let effective_input = input_file_coverage
                .map(|coverage| coverage.effective_for_file(row_file.as_deref()));
            let actual_input = effective_input.as_ref().unwrap_or(&input.coverage);
            let mut causes = actual_input.incomplete_reasons();
            let mut group_partition = actual_input.partition().clone();
            for tuple in &rows.tuples {
                state.check_cancelled()?;
                if let Some(gap) = &tuple.witness_gap {
                    causes.extend(gap.incomplete_reasons());
                    if input.file_partitioned.is_some() {
                        group_partition = group_partition.union(gap.partition().clone());
                    }
                }
            }
            if input.file_partitioned.is_none() {
                group_partition = group_partition.union(input.witness_partition.clone());
                if rows.tuples.iter().any(|tuple| !tuple.witness_sound) {
                    causes.extend(input.witness_reasons.iter().copied());
                }
            }
            if rows.truncated {
                causes.push(PolicyIncompleteReason::PipelineRowBudget);
            }
            if has_unknown_inputs || has_unproved_file {
                causes.push(PolicyIncompleteReason::CapabilityIncomplete);
            }
            if rows
                .tuples
                .iter()
                .any(|tuple| !tuple.may_evidence.is_definite())
            {
                causes.push(PolicyIncompleteReason::MayProofIncomplete);
            }
            if causes.is_empty() {
                causes.push(PolicyIncompleteReason::CapabilityIncomplete);
            }
            causes.sort();
            causes.dedup();
            witness_reasons.extend(causes.iter().copied());
            witness_partition = witness_partition.union(group_partition.clone());
            witness_reasons.sort();
            witness_reasons.dedup();
            let group_coverage = RelationCoverage::incomplete(causes).in_partition(group_partition);
            coverage = coverage.meet(group_coverage.clone());
            if let Some(partitioned) = &mut file_partitioned
                && let Some(file_coverage) = &mut partitioned.file_coverage
            {
                file_coverage.restrict(row_file.clone(), group_coverage.clone());
            }
            let Ok(gap) =
                gap_memo.allocate_with(group_coverage.retained_heap_bytes(), || group_coverage)
            else {
                coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                break 'groups;
            };
            let merged = match witness_gap {
                Some(existing) => {
                    gap_memo.meet_folded(Some(gap), true, &existing, state.cancellation)
                }
                None => Ok(Some(gap)),
            };
            match merged {
                Ok(gap) => (false, gap),
                Err(WitnessGapError::Cancelled) => {
                    return Err(RelationalAssertionEvaluationError::Cancelled);
                }
                Err(WitnessGapError::Memory) => {
                    coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
                    break 'groups;
                }
            }
        } else {
            (witness_sound, witness_gap)
        };
        let tuple = EvalTuple {
            row_file,
            values,
            scopes,
            contributors,
            in_all_world: rows.tuples.iter().any(|tuple| tuple.in_all_world),
            in_none_world: rows.tuples.iter().any(|tuple| tuple.in_none_world),
            witness_sound,
            witness_gap,
            may_evidence: may_reasons,
            owner_exhaustive,
        };
        // The key values have moved into the output tuple.
        scratch_reservation.release(key_bytes);
        let tuple_remaining_bytes = eval_tuple_bytes(&tuple)
            .saturating_sub(tuple_contributors_reserved)
            .saturating_sub(tuple_may_reasons_reserved);
        if group_reservation.reserve(tuple_remaining_bytes).is_err() {
            coverage = state.truncate_relation_for_memory(coverage, &mut file_partitioned);
            break;
        }
        group_reservation.take_into(&mut reservation);
        tuples.push(tuple);
        if any_asserted_aggregate {
            aggregate_evidence.push(per_aggregate);
        }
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
        witness_partition,
        unknown_inputs,
        file_partitioned,
        _memory_reservation: reservation,
        aggregate_evidence: any_asserted_aggregate.then_some(aggregate_evidence),
    })
}

fn group_needs_tuple_evidence(
    plan: &RelationalPlanIr,
    relation_id: IrRelationId,
    key_width: usize,
    layout: &[IrColumn],
) -> bool {
    let used_by_relation = plan.relations.iter().any(|relation| match &relation.op {
        IrRelationOp::Source { .. } => false,
        IrRelationOp::Project { input, .. }
        | IrRelationOp::Filter { input, .. }
        | IrRelationOp::Group { input, .. } => *input == relation_id,
        IrRelationOp::Join { left, right, .. } => *left == relation_id || *right == relation_id,
    });
    if used_by_relation {
        return true;
    }
    plan.assertions.iter().any(|assertion| {
        assertion.relation == relation_id
            && layout
                .iter()
                .position(|column| column == &assertion.column)
                .is_none_or(|index| index < key_width)
    })
}

fn collect_contributors<'a>(
    tuples: impl IntoIterator<Item = &'a EvalTuple> + Clone,
    binding_order: &HashMap<String, usize>,
    limit: usize,
    reservation: &mut MemoryReservation,
) -> Result<Vec<Vec<RelationalViolationRow>>, MemoryBudgetExceeded> {
    let count = tuples
        .clone()
        .into_iter()
        .flat_map(|tuple| tuple.contributors.iter())
        .take(limit)
        .count();
    reservation.reserve(count * size_of::<Vec<RelationalViolationRow>>())?;
    let mut collected = Vec::with_capacity(count);
    for contributor in tuples
        .into_iter()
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

impl From<WitnessGapError> for FoldError {
    fn from(error: WitnessGapError) -> Self {
        match error {
            WitnessGapError::Memory => Self::Memory,
            WitnessGapError::Cancelled => {
                Self::Evaluation(RelationalAssertionEvaluationError::Cancelled)
            }
        }
    }
}

fn world_contains(tuple: &EvalTuple, world: NamedWorld) -> bool {
    tuple.witness_sound
        && match world {
            NamedWorld::All => tuple.in_all_world,
            NamedWorld::None => tuple.in_none_world,
        }
}

#[allow(clippy::too_many_arguments)]
fn world_aggregate(
    world: NamedWorld,
    relation: &EvalRelation,
    rows: &[&EvalTuple],
    matching: &[&EvalTuple],
    aggregate: &IrAggregate,
    binding_order: &HashMap<String, usize>,
    reservation: &mut MemoryReservation,
    scratch: &mut MemoryReservation,
    state: &EvalState<'_>,
) -> Result<Option<WorldAggregate>, FoldError> {
    let mut group_present = false;
    for tuple in rows {
        state.check_cancelled()?;
        group_present |= world_contains(tuple, world);
    }
    if !group_present {
        return Ok(None);
    }
    let matching_world = matching
        .iter()
        .copied()
        .take_while(|_| {
            !state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
        })
        .filter(|tuple| world_contains(tuple, world));
    let has_matching = matching_world.clone().next().is_some();
    let actual = fold_matching(
        relation,
        matching_world,
        aggregate,
        &state.memory_budget,
        state.cancellation,
    )?;
    let source = if has_matching { matching } else { rows };
    let selected = source
        .iter()
        .copied()
        .take_while(|_| {
            !state
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
        })
        .filter(|tuple| world_contains(tuple, world));
    let may_evidence = try_merge_may_evidence(
        selected.clone(),
        reservation,
        scratch,
        state.may_evidence,
        state.cancellation,
    )?;
    state.check_cancelled()?;
    let causal_may_evidence = if world == NamedWorld::All {
        let mut excluded_may = false;
        for tuple in matching {
            state.check_cancelled()?;
            excluded_may |= !world_contains(tuple, world) && tuple.may_evidence.has_may();
        }
        if excluded_may {
            let excluded = matching
                .iter()
                .copied()
                .take_while(|_| {
                    !state
                        .cancellation
                        .is_some_and(CancellationToken::is_cancelled)
                })
                .filter(|tuple| !world_contains(tuple, world) && tuple.may_evidence.has_may());
            let causal = try_merge_may_evidence(
                selected.clone().chain(excluded),
                reservation,
                scratch,
                state.may_evidence,
                state.cancellation,
            )?;
            state.check_cancelled()?;
            Some(causal)
        } else {
            None
        }
    } else {
        None
    };
    let contributors = collect_contributors(
        selected,
        binding_order,
        state.limits.max_representative_tuples,
        reservation,
    )?;
    state.check_cancelled()?;
    Ok(Some(WorldAggregate {
        actual,
        contributors,
        may_evidence,
        causal_may_evidence,
        has_matching,
    }))
}

fn universal_bounds(
    relation: &EvalRelation,
    matching: &[&EvalTuple],
    aggregate: &IrAggregate,
    total: u64,
    budget: &Arc<ExecutionMemoryBudget>,
    previous_definite: Option<u64>,
    cancellation: Option<&CancellationToken>,
) -> Result<(u64, u64), FoldError> {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return Err(FoldError::Evaluation(
            RelationalAssertionEvaluationError::Cancelled,
        ));
    }
    if matches!(
        aggregate.op,
        IrAggregateOp::SetEqual | IrAggregateOp::Subset | IrAggregateOp::OrderedEqual
    ) {
        return Ok((0, 1));
    }
    let definite = || {
        matching
            .iter()
            .copied()
            .take_while(|_| !cancellation.is_some_and(CancellationToken::is_cancelled))
            .filter(|tuple| is_decisive_blocker(tuple))
    };
    let d = if let Some(value) = previous_definite {
        value
    } else {
        fold_matching(relation, definite(), aggregate, budget, cancellation)?
    };
    let bounds = match aggregate.op {
        IrAggregateOp::Count => (
            if aggregate.predicates.is_empty() {
                d.max(1)
            } else {
                d
            },
            total,
        ),
        IrAggregateOp::CountDistinct | IrAggregateOp::Max | IrAggregateOp::Any => (d, total),
        IrAggregateOp::All => (total, d),
        IrAggregateOp::Min => {
            let index = aggregate
                .value
                .as_ref()
                .and_then(|column| relation.index_of(column));
            if definite().any(|tuple| {
                index.is_some_and(|i| {
                    matches!(tuple.values.get(i), Some(Some(RowScalar::Integer(_))))
                })
            }) {
                (total, d)
            } else {
                let mut max = aggregate.clone();
                max.op = IrAggregateOp::Max;
                (
                    0,
                    fold_matching(
                        relation,
                        matching.iter().copied(),
                        &max,
                        budget,
                        cancellation,
                    )?,
                )
            }
        }
        IrAggregateOp::SetEqual | IrAggregateOp::Subset | IrAggregateOp::OrderedEqual => {
            unreachable!()
        }
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return Err(FoldError::Evaluation(
            RelationalAssertionEvaluationError::Cancelled,
        ));
    }
    Ok(bounds)
}

/// Fold one group's `:where`-matching rows into the integer an assertion compares.
fn fold_matching<'a, I>(
    relation: &EvalRelation,
    matching: I,
    aggregate: &IrAggregate,
    memory_budget: &Arc<ExecutionMemoryBudget>,
    cancellation: Option<&CancellationToken>,
) -> Result<u64, FoldError>
where
    I: IntoIterator<Item = &'a EvalTuple> + Clone,
    I::IntoIter: Clone,
{
    let mut scratch = MemoryReservation::new(Arc::clone(memory_budget));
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
    let rows = || {
        matching
            .clone()
            .into_iter()
            .take_while(|_| !cancellation.is_some_and(CancellationToken::is_cancelled))
    };
    let values = || {
        value_index
            .into_iter()
            .flat_map(|index| rows().map(move |tuple| tuple.values[index].as_ref()))
    };
    let value = match aggregate.op {
        IrAggregateOp::Count => rows().count() as u64,
        IrAggregateOp::CountDistinct => {
            let index =
                value_index.ok_or_else(|| invalid_plan("count-distinct value is unavailable"))?;
            distinct_values(rows(), index, relation.scoped[index], &mut scratch)?.len() as u64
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
            let (left, right) = aggregate
                .sets
                .as_ref()
                .ok_or_else(|| invalid_plan("set operands are unavailable"))?;
            let left_index = relation.index_of(left).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: left.qualifier.clone(),
                }
            })?;
            let right_index = relation.index_of(right).ok_or_else(|| {
                RelationalAssertionEvaluationError::MissingTupleBinding {
                    binding: right.qualifier.clone(),
                }
            })?;
            let same_file = relation.scoped[left_index] && relation.scoped[right_index];
            let left = distinct_values(rows(), left_index, same_file, &mut scratch)?;
            let right = distinct_values(rows(), right_index, same_file, &mut scratch)?;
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
                .ok_or_else(|| invalid_plan("ordered sequences are unavailable"))?;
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
                ordered_sequence(relation, rows(), &sequences.left, same_file, &mut scratch)?;
            let right =
                ordered_sequence(relation, rows(), &sequences.right, same_file, &mut scratch)?;
            u64::from(left.is_some() && left == right)
        }
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return Err(FoldError::Evaluation(
            RelationalAssertionEvaluationError::Cancelled,
        ));
    }
    Ok(value)
}

fn distinct_values<'a>(
    tuples: impl IntoIterator<Item = &'a EvalTuple>,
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
fn ordered_sequence<'a>(
    relation: &EvalRelation,
    tuples: impl IntoIterator<Item = &'a EvalTuple>,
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

fn source_reason_matches(
    existing: &str,
    label: Option<(&str, &str)>,
    detail: Option<&str>,
) -> bool {
    let Some((name, value)) = label else {
        return existing == detail.unwrap_or("explicit may row");
    };
    let Some(rest) = existing
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix('='))
        .and_then(|rest| rest.strip_prefix(value))
    else {
        return false;
    };
    match detail {
        Some(detail) => rest.strip_prefix(": ") == Some(detail),
        None => rest.is_empty(),
    }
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
fn row_may_evidence(
    row: &UnitRowItem,
    undecided_selections: &[(String, String)],
    policy: MayEvidencePolicy,
    budget: &Arc<ExecutionMemoryBudget>,
    handles: &mut MemoryReservation,
) -> Result<MayEvidence, MemoryBudgetExceeded> {
    use brokk_bifrost_rql_api::structural::search::unit_rows::UnitRowScalar;
    let field = |name| {
        row.fields
            .iter()
            .find(|field| field.name.as_ref() == name)
            .map(|field| &field.value)
    };
    let detail = row
        .evidence
        .as_ref()
        .and_then(|evidence| evidence.reason.as_deref())
        .or_else(|| match field("reason") {
            Some(UnitRowScalar::String(reason) | UnitRowScalar::ConstrainedEnum(reason)) => {
                Some(reason.as_ref())
            }
            _ => None,
        });
    let mut may = false;
    let mut overflow = false;
    let handles_before = handles.bytes();
    let mut reasons: Vec<Arc<SharedCertaintyReason>> = Vec::new();
    let result = (|| {
        let mut add = |label: Option<(&str, &str)>,
                       detail: Option<&str>|
         -> Result<(), MemoryBudgetExceeded> {
            may = true;
            if policy == MayEvidencePolicy::WithholdAsObligation {
                return Ok(());
            }
            if overflow {
                return Ok(());
            }
            if reasons.iter().any(|r| {
                matches!(&r.reason,
                    CertaintyReason::MayEvidence { reason } if source_reason_matches(reason, label, detail))
            }) {
                return Ok(());
            }
            if reasons.len() == brokk_bifrost_policy_api::MAX_TYPED_REASONS {
                overflow = true;
                reasons = Vec::new();
                handles.release(handles.bytes() - handles_before);
                return Ok(());
            }
            let len = match label {
                Some((name, value)) => name
                    .len()
                    .saturating_add(1)
                    .saturating_add(value.len())
                    .saturating_add(detail.map_or(0, |s| 2usize.saturating_add(s.len()))),
                None => detail.unwrap_or("explicit may row").len(),
            };
            let payload = budget.try_reserve(shared_reason_payload_bytes(len))?;
            if reasons.len() == reasons.capacity() {
                let old = reasons.capacity();
                let next = old.max(1).saturating_mul(2);
                handles.reserve(next.saturating_mul(size_of::<Arc<SharedCertaintyReason>>()))?;
                reasons.reserve_exact(next - reasons.len());
                handles.release(old.saturating_mul(size_of::<Arc<SharedCertaintyReason>>()));
                if reasons.capacity() > next {
                    handles.reserve(
                        (reasons.capacity() - next)
                            .saturating_mul(size_of::<Arc<SharedCertaintyReason>>()),
                    )?;
                }
            }
            let mut text = String::with_capacity(len);
            if let Some((name, value)) = label {
                text.push_str(name);
                text.push('=');
                text.push_str(value);
                if let Some(detail) = detail {
                    text.push_str(": ");
                    text.push_str(detail);
                }
            } else {
                text.push_str(detail.unwrap_or("explicit may row"));
            }
            reasons.push(Arc::new(SharedCertaintyReason {
                reason: CertaintyReason::MayEvidence { reason: text },
                _reservation: payload,
            }));
            Ok(())
        };
        if row.domain == brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain::CallBinding
            && row.evidence.as_ref().is_some_and(|evidence| {
                evidence.proof
                    == brokk_bifrost_rql_api::structural::results::CodeQuerySemanticProof::Unproven
            })
        {
            add(None, detail)?;
        }
        if let Some(UnitRowScalar::ConstrainedEnum(certainty)) = field("certainty")
            && matches!(certainty.as_ref(), "may" | "possible")
        {
            add(None, detail)?;
        }
        for value in &row.fields {
            let UnitRowScalar::ConstrainedEnum(label) = &value.value else {
                continue;
            };
            if undecided_selections
                .iter()
                .any(|(name, selected)| **name == *value.name && **selected == **label)
            {
                add(Some((&value.name, label)), detail)?;
            }
        }
        if !may {
            Ok(MayEvidence::Definite)
        } else if policy == MayEvidencePolicy::WithholdAsObligation {
            Ok(MayEvidence::Withheld)
        } else if overflow {
            Ok(MayEvidence::ReasonOverflow)
        } else {
            Ok(MayEvidence::Possible(reasons))
        }
    })();
    if result.is_err() {
        handles.release(handles.bytes() - handles_before);
    }
    result
}

fn try_merge_may_evidence<'a>(
    tuples: impl IntoIterator<Item = &'a EvalTuple>,
    output_reservation: &mut MemoryReservation,
    scratch_reservation: &mut MemoryReservation,
    policy: MayEvidencePolicy,
    cancellation: Option<&CancellationToken>,
) -> Result<MayEvidence, WitnessGapError> {
    try_merge_may_evidence_refs(
        tuples.into_iter().map(|tuple| &tuple.may_evidence),
        output_reservation,
        scratch_reservation,
        policy,
        cancellation,
    )
}

fn try_merge_may_evidence_refs<'a>(
    evidences: impl IntoIterator<Item = &'a MayEvidence>,
    output_reservation: &mut MemoryReservation,
    scratch_reservation: &mut MemoryReservation,
    policy: MayEvidencePolicy,
    cancellation: Option<&CancellationToken>,
) -> Result<MayEvidence, WitnessGapError> {
    if policy == MayEvidencePolicy::WithholdAsObligation {
        for evidence in evidences {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(WitnessGapError::Cancelled);
            }
            if evidence.has_may() {
                return Ok(MayEvidence::Withheld);
            }
        }
        return Ok(MayEvidence::Definite);
    }
    let scratch_before = scratch_reservation.bytes();
    let output_before = output_reservation.bytes();
    let result = (|| -> Result<MayEvidence, WitnessGapError> {
        let mut seen = HashSet::<&CertaintyReason>::new();
        let mut seen_summaries = HashSet::<*const SharedMayEvidence>::new();
        let mut summary_charge = 0usize;
        let mut seen_charge = 0usize;
        let mut reasons = Vec::<Arc<SharedCertaintyReason>>::new();
        for item in evidences {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return Err(WitnessGapError::Cancelled);
            }
            let evidence = match item {
                MayEvidence::Shared(shared) => {
                    let id = Arc::as_ptr(shared);
                    if seen_summaries.contains(&id) {
                        continue;
                    }
                    if seen_summaries.len() == seen_summaries.capacity() {
                        let next = seen_summaries
                            .len()
                            .saturating_add(1)
                            .checked_next_power_of_two()
                            .unwrap_or(usize::MAX)
                            .saturating_mul(4 * (size_of::<*const SharedMayEvidence>() + 1))
                            .saturating_add(64);
                        scratch_reservation.reserve(next)?;
                        seen_summaries.reserve(1);
                        scratch_reservation.release(summary_charge);
                        summary_charge = next;
                    }
                    seen_summaries.insert(id);
                    &shared.evidence
                }
                evidence => evidence,
            };
            if matches!(evidence, MayEvidence::ReasonOverflow) {
                return Ok(MayEvidence::ReasonOverflow);
            }
            if let MayEvidence::Possible(shared) = evidence {
                for reason in shared {
                    if seen.contains(&reason.reason) {
                        continue;
                    }
                    if seen.len() == brokk_bifrost_policy_api::MAX_TYPED_REASONS {
                        return Ok(MayEvidence::ReasonOverflow);
                    }
                    if seen.len() == seen.capacity() {
                        let new_charge = seen
                            .len()
                            .saturating_add(1)
                            .checked_next_power_of_two()
                            .unwrap_or(usize::MAX)
                            .saturating_mul(4 * (size_of::<&CertaintyReason>() + 1))
                            .saturating_add(64);
                        scratch_reservation.reserve(new_charge)?;
                        seen.reserve(1);
                        scratch_reservation.release(seen_charge);
                        seen_charge = new_charge;
                    }
                    seen.insert(&reason.reason);
                    if reasons.len() == reasons.capacity() {
                        let old = reasons.capacity();
                        let next = old.max(1).saturating_mul(2);
                        output_reservation.reserve(
                            next.saturating_mul(size_of::<Arc<SharedCertaintyReason>>()),
                        )?;
                        reasons.reserve_exact(next - reasons.len());
                        output_reservation
                            .release(old.saturating_mul(size_of::<Arc<SharedCertaintyReason>>()));
                        if reasons.capacity() > next {
                            output_reservation.reserve(
                                (reasons.capacity() - next)
                                    .saturating_mul(size_of::<Arc<SharedCertaintyReason>>()),
                            )?;
                        }
                    }
                    reasons.push(Arc::clone(reason));
                }
            }
        }
        reasons.sort_unstable_by(|a, b| a.reason.cmp(&b.reason));
        Ok(if reasons.is_empty() {
            MayEvidence::Definite
        } else {
            MayEvidence::Possible(reasons)
        })
    })();
    scratch_reservation.release(scratch_reservation.bytes() - scratch_before);
    if result.is_err() || matches!(result, Ok(MayEvidence::ReasonOverflow)) {
        output_reservation.release(output_reservation.bytes() - output_before);
    }
    result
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
            row_may_evidence(
                &row,
                &[],
                MayEvidencePolicy::PublishAsPossible,
                &ExecutionMemoryBudget::unlimited(),
                &mut MemoryReservation::empty()
            )
            .unwrap()
            .to_finding_reasons(),
            vec![CertaintyReason::MayEvidence {
                reason: "nil_path_condition_undecided".into()
            }]
        );
    }
}

#[cfg(test)]
mod reservation_regression_tests {
    use super::*;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20974: shared may payloads remain charged until the last handle drops"
    )]
    fn shared_may_reason_charge_outlives_source() {
        use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
        use brokk_bifrost_rql_api::structural::search::unit_rows::{UnitRowField, UnitRowScalar};
        let reason_text = "x".repeat(128);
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
                    value: UnitRowScalar::String(reason_text.clone().into()),
                },
            ],
            projected_field_names: Vec::new(),
            unknown_fields: Vec::new(),
            terminal: None,
            provenance: Vec::new(),
            provenance_truncated: false,
        };
        let expected_payload = shared_reason_payload_bytes(reason_text.len());
        let short_budget = ExecutionMemoryBudget::new(expected_payload - 1, None);
        let mut short_handles = MemoryReservation::new(Arc::clone(&short_budget));
        assert!(
            row_may_evidence(
                &row,
                &[],
                MayEvidencePolicy::PublishAsPossible,
                &short_budget,
                &mut short_handles,
            )
            .is_err()
        );

        let budget = ExecutionMemoryBudget::new(1024 * 1024, None);
        let mut source_handles = MemoryReservation::new(Arc::clone(&budget));
        let source = row_may_evidence(
            &row,
            &[],
            MayEvidencePolicy::PublishAsPossible,
            &budget,
            &mut source_handles,
        )
        .unwrap();
        let mut retained_handles = MemoryReservation::new(Arc::clone(&budget));
        retained_handles.reserve(source.handle_bytes()).unwrap();
        let retained = source.clone();
        drop(source);
        drop(source_handles);
        assert_eq!(
            budget.local_live_bytes(),
            expected_payload + retained_handles.bytes()
        );
        drop(retained);
        assert_eq!(budget.local_live_bytes(), retained_handles.bytes());
        drop(retained_handles);
        assert_eq!(budget.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20974: rejected join candidates must release may reason charges"
    )]
    fn rejected_join_candidate_releases_reason_charge() {
        use super::super::ir::{IrLimits, IrRelation};
        let schema = IrSchema::default();
        let relation = |id, left, right| IrRelation {
            id: IrRelationId(id),
            name: format!("r{id}"),
            schema: schema.clone(),
            op: IrRelationOp::Join {
                left: IrRelationId(left),
                right: IrRelationId(right),
                kind: IrJoinKind::Inner,
                on: Vec::new(),
            },
        };
        let plan = RelationalPlanIr {
            relations: vec![relation(0, 0, 0), relation(1, 0, 0), relation(2, 0, 1)],
            assertions: Vec::new(),
            limits: IrLimits::default(),
        };
        let budget = ExecutionMemoryBudget::new(64 * 1024, None);
        let tuple = |value, may_evidence: MayEvidence| EvalTuple {
            row_file: None,
            values: vec![Some(RowScalar::String(value))],
            scopes: vec![None],
            contributors: vec![Vec::new()],
            in_all_world: true,
            in_none_world: may_evidence.is_definite(),
            witness_sound: true,
            witness_gap: None,
            may_evidence,
            owner_exhaustive: None,
        };
        let make_relation = |tuples| EvalRelation {
            layout: Vec::new(),
            scoped: Vec::new(),
            tuples,
            coverage: RelationCoverage::exhaustive(),
            witness_reasons: Vec::new(),
            witness_partition: CoveragePartition::query_scope(),
            unknown_inputs: UnknownInputEvidence::default(),
            file_partitioned: None,
            _memory_reservation: MemoryReservation::empty(),
            aggregate_evidence: None,
        };
        let left = make_relation(vec![tuple("left".into(), MayEvidence::Definite)]);
        let right = make_relation(vec![
            tuple("small".into(), MayEvidence::Definite),
            tuple(
                "v".repeat(128 * 1024),
                MayEvidence::Possible(vec![Arc::new(SharedCertaintyReason {
                    _reservation: budget
                        .try_reserve(shared_reason_payload_bytes(4096))
                        .unwrap(),
                    reason: CertaintyReason::MayEvidence {
                        reason: "r".repeat(4096),
                    },
                })]),
            ),
        ]);
        let mut state = EvalState {
            memory_budget: Arc::clone(&budget),
            cancellation: None,
            limits: IrLimits::default(),
            comparisons: 0,
            limit_exceeded: false,
            relation_wide_limit_exceeded: false,
            memory_budget_refused: false,
            work: RelationalEvaluationWork::default(),
            file_inputs: None,
            owner_proof: None,
            may_evidence: MayEvidencePolicy::PublishAsPossible,
        };
        let joined = evaluate_join(
            &plan,
            &left,
            &right,
            IrRelationId(2),
            IrJoinKind::Inner,
            &[],
            &mut state,
        )
        .unwrap();
        assert!(state.memory_budget_refused);
        assert_eq!(joined.tuples.len(), 1);
        assert_eq!(
            joined._memory_reservation.bytes(),
            eval_tuple_bytes(&joined.tuples[0])
        );
        assert_eq!(
            budget.local_live_bytes(),
            joined._memory_reservation.bytes() + shared_reason_payload_bytes(4096)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20974: a definite count above u32 must still exceed a u32 maximum"
    )]
    fn definite_lower_bound_above_u32_max() {
        let value = u64::from(u32::MAX) + 1;
        for cardinality in [
            AssertCardinality::AtMost(u32::MAX),
            AssertCardinality::Exactly(u32::MAX),
        ] {
            assert_eq!(
                definite_lower_bound_verdict(cardinality, true, Some(value)),
                Some(DefiniteLowerBoundVerdict::Violated(value))
            );
        }
        assert_eq!(
            definite_lower_bound_verdict(AssertCardinality::AtLeast(u32::MAX), true, Some(value)),
            Some(DefiniteLowerBoundVerdict::Satisfied)
        );
    }
}

#[cfg(test)]
mod may_settlement_regressions {
    use super::*;
    use std::str::FromStr;

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21534: optional rows cannot prove an all-fold clean pass"
    )]
    fn optional_all_does_not_prove_lower_bound() {
        let aggregate = IrAggregate {
            name: FromStr::from_str("a").unwrap(),
            op: IrAggregateOp::All,
            value: None,
            sequences: None,
            sets: None,
            predicates: Vec::new(),
            output: IrColumn::new("g", "a"),
        };
        assert_eq!(
            settle_assertion(
                AssertCardinality::AtLeast(1),
                &aggregate,
                1,
                true,
                true,
                None,
                MayEvidencePolicy::PublishAsPossible,
                None,
                true,
                false,
                false,
                false,
                &MayEvidence::Definite
            ),
            MaySettlement::UnprovenPass
        );
        assert_eq!(
            settle_assertion(
                AssertCardinality::AtMost(1),
                &aggregate,
                1,
                true,
                true,
                None,
                MayEvidencePolicy::PublishAsPossible,
                None,
                true,
                false,
                false,
                false,
                &MayEvidence::Definite
            ),
            MaySettlement::CertainPass
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21534: excess distinct may reasons must release the discarded reservation"
    )]
    fn reason_overflow_is_absorbing_and_releases_memory() {
        let budget = ExecutionMemoryBudget::unlimited();
        let mut tuples = Vec::new();
        for i in 0..257 {
            let reason = format!("reason-{i}");
            let reservation = budget
                .try_reserve(shared_reason_payload_bytes(reason.len()))
                .unwrap();
            tuples.push(EvalTuple {
                row_file: None,
                values: vec![],
                scopes: vec![],
                contributors: vec![],
                in_all_world: true,
                in_none_world: false,
                witness_sound: true,
                witness_gap: None,
                may_evidence: MayEvidence::Possible(vec![Arc::new(SharedCertaintyReason {
                    reason: CertaintyReason::MayEvidence { reason },
                    _reservation: reservation,
                })]),
                owner_exhaustive: None,
            });
        }
        let mut output = MemoryReservation::new(Arc::clone(&budget));
        let mut scratch = MemoryReservation::new(Arc::clone(&budget));
        let evidence = try_merge_may_evidence(
            tuples.iter().take(256),
            &mut output,
            &mut scratch,
            MayEvidencePolicy::PublishAsPossible,
            None,
        )
        .unwrap();
        assert_eq!(evidence.to_finding_reasons().len(), 256);
        drop(evidence);
        output.release_all();
        let overflow = try_merge_may_evidence(
            tuples.iter(),
            &mut output,
            &mut scratch,
            MayEvidencePolicy::PublishAsPossible,
            None,
        )
        .unwrap();
        assert!(matches!(overflow, MayEvidence::ReasonOverflow));
        assert_eq!(output.bytes(), 0);
        assert_eq!(scratch.bytes(), 0);
        let overflow_tuple = EvalTuple {
            row_file: None,
            values: Vec::new(),
            scopes: Vec::new(),
            contributors: Vec::new(),
            in_all_world: true,
            in_none_world: false,
            witness_sound: true,
            witness_gap: None,
            may_evidence: overflow,
            owner_exhaustive: None,
        };
        let propagated = try_merge_may_evidence(
            std::iter::once(&overflow_tuple),
            &mut output,
            &mut scratch,
            MayEvidencePolicy::PublishAsPossible,
            None,
        )
        .unwrap();
        assert!(matches!(propagated, MayEvidence::ReasonOverflow));
        assert_eq!(output.bytes(), 0);
        drop(overflow_tuple);
        drop(output);
        drop(scratch);
        drop(tuples);
        assert_eq!(budget.local_live_bytes(), 0);
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21534: source reason overflow drops every reason reservation"
)]
fn source_may_reason_overflow_releases_reservations() {
    use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
    use brokk_bifrost_rql_api::structural::search::unit_rows::{UnitRowField, UnitRowScalar};
    let fields = (0..257)
        .map(|i| UnitRowField {
            name: format!("field-{i}").into(),
            value: UnitRowScalar::ConstrainedEnum("open".into()),
        })
        .collect::<Vec<_>>();
    let selections = (0..257)
        .map(|i| (format!("field-{i}"), "open".to_owned()))
        .collect::<Vec<_>>();
    let mut row = UnitRowItem {
        domain: DetailedCodeQueryDomain::NilnessOperation,
        path: "main.go".into(),
        range: None,
        evidence: None,
        coverage: None,
        fields,
        projected_field_names: Vec::new(),
        unknown_fields: Vec::new(),
        terminal: None,
        provenance: Vec::new(),
        provenance_truncated: false,
    };
    let budget = ExecutionMemoryBudget::unlimited();
    let mut handles = MemoryReservation::new(Arc::clone(&budget));
    let overflow = row_may_evidence(
        &row,
        &selections,
        MayEvidencePolicy::PublishAsPossible,
        &budget,
        &mut handles,
    )
    .unwrap();
    assert!(matches!(overflow, MayEvidence::ReasonOverflow));
    assert_eq!(handles.bytes(), 0);
    assert_eq!(budget.local_live_bytes(), 0);
    row.fields.pop();
    let bounded = row_may_evidence(
        &row,
        &selections,
        MayEvidencePolicy::PublishAsPossible,
        &budget,
        &mut handles,
    )
    .unwrap();
    assert_eq!(bounded.to_finding_reasons().len(), 256);
    let exact_limit = budget.local_live_bytes();
    drop(bounded);
    drop(handles);
    assert_eq!(budget.local_live_bytes(), 0);
    row.fields.push(UnitRowField {
        name: "field-256".into(),
        value: UnitRowScalar::ConstrainedEnum("open".into()),
    });
    let tight = ExecutionMemoryBudget::new(exact_limit, None);
    let mut tight_handles = MemoryReservation::new(Arc::clone(&tight));
    let saturated = row_may_evidence(
        &row,
        &selections,
        MayEvidencePolicy::PublishAsPossible,
        &tight,
        &mut tight_handles,
    )
    .unwrap();
    assert!(matches!(saturated, MayEvidence::ReasonOverflow));
    assert_eq!(tight_handles.bytes(), 0);
    assert_eq!(tight.local_live_bytes(), 0);
    let short = ExecutionMemoryBudget::new(shared_reason_payload_bytes(12) + 32, None);
    let mut short_handles = MemoryReservation::new(Arc::clone(&short));
    assert!(
        row_may_evidence(
            &row,
            &selections,
            MayEvidencePolicy::PublishAsPossible,
            &short,
            &mut short_handles
        )
        .is_err()
    );
    assert_eq!(short_handles.bytes(), 0);
    assert_eq!(short.local_live_bytes(), 0);
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21534: unused definite distinct folds can exhaust the query memory budget"
)]
fn distinct_lower_bound_is_only_computed_when_the_assertion_can_use_it() {
    use super::tests::{argument, join_plan};
    use brokk_bifrost_rql_api::structural::search::unit_rows::{UnitRowField, UnitRowScalar};
    use std::str::FromStr;

    let mut may = argument("site", "may", 2, None, false);
    may.fields.push(UnitRowField {
        name: "certainty".into(),
        value: UnitRowScalar::ConstrainedEnum("possible".into()),
    });
    let rows = [
        argument("site", "a", 0, None, false),
        argument("site", "b", 1, None, false),
        may,
    ];
    let peers = [argument("site", "peer", 0, None, false)];
    let left = RowBindingName::from_str("arg").unwrap();
    let right = RowBindingName::from_str("other").unwrap();
    for (policy, cardinality, expected_lower) in [
        (
            MayEvidencePolicy::PublishAsPossible,
            AssertCardinality::AtMost(0),
            None,
        ),
        (
            MayEvidencePolicy::PublishAsPossible,
            AssertCardinality::Exactly(0),
            None,
        ),
        (
            MayEvidencePolicy::PublishAsPossible,
            AssertCardinality::AtLeast(0),
            None,
        ),
        (
            MayEvidencePolicy::WithholdAsObligation,
            AssertCardinality::AtLeast(0),
            None,
        ),
        (
            MayEvidencePolicy::PublishAsPossible,
            AssertCardinality::AtLeast(2),
            Some(2),
        ),
        (
            MayEvidencePolicy::PublishAsPossible,
            AssertCardinality::AtLeast(3),
            None,
        ),
        (
            MayEvidencePolicy::PublishAsPossible,
            AssertCardinality::AtLeast(4),
            None,
        ),
        (
            MayEvidencePolicy::WithholdAsObligation,
            AssertCardinality::AtMost(0),
            Some(2),
        ),
    ] {
        let case_rows = if matches!(cardinality, AssertCardinality::AtLeast(3)) {
            &rows[1..]
        } else {
            &rows[..]
        };
        let inputs = [
            RelationalInput {
                binding: &left,
                rows: case_rows,
                coverage: RelationCoverage::exhaustive(),
            },
            RelationalInput {
                binding: &right,
                rows: &peers,
                coverage: RelationCoverage::exhaustive(),
            },
        ];
        let mut plan = join_plan(IrJoinKind::Inner, cardinality);
        let IrRelationOp::Group { aggregates, .. } = &mut plan.relations[3].op else {
            unreachable!()
        };
        aggregates[0].op = IrAggregateOp::CountDistinct;
        aggregates[0].value = Some(IrColumn::new("arg", "id"));
        super::validate_plan_ir(&plan).unwrap();
        let inputs_by_binding = inputs
            .iter()
            .map(|input| (input.binding.as_str(), input))
            .collect();
        let referenced = referenced_columns(&plan);
        let order = binding_declaration_order(&plan);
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
            may_evidence: policy,
        };
        let mut relations = Vec::new();
        for relation in &plan.relations {
            let evaluated = evaluate_relation(
                &plan,
                relation.id,
                &relations,
                &inputs_by_binding,
                &referenced,
                &order,
                &mut state,
            )
            .unwrap();
            relations.push(Some(evaluated));
        }
        let group = relations[3].as_ref().unwrap();
        assert_eq!(group.tuples.len(), 1);
        let lower = group
            .aggregate_evidence(0, Some(0))
            .unwrap()
            .definite_lower_bound
            .as_ref()
            .map(|(value, _)| *value);
        assert_eq!(lower, expected_lower, "{policy:?} {cardinality:?}");
        if matches!(cardinality, AssertCardinality::AtLeast(2)) {
            let result = evaluate_plan(&plan, &inputs, &mut state).unwrap();
            assert!(
                result.violations.is_empty() && result.unmet_obligations.is_empty(),
                "{result:?}"
            );
        }
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon(
    "#21534: duplicate source reasons must not allocate before their budget is reserved"
)]
fn duplicate_source_reasons_fit_the_single_reason_budget() {
    use brokk_bifrost_rql_api::structural::DetailedCodeQueryDomain;
    use brokk_bifrost_rql_api::structural::search::unit_rows::{UnitRowField, UnitRowScalar};

    assert!(source_reason_matches("explicit may row", None, None));
    assert!(source_reason_matches("detail", None, Some("detail")));
    assert!(!source_reason_matches("detail!", None, Some("detail")));
    assert!(source_reason_matches(
        "name=value",
        Some(("name", "value")),
        None
    ));
    assert!(!source_reason_matches(
        "name=value: d",
        Some(("name", "value")),
        None
    ));
    assert!(source_reason_matches(
        "name=value: d",
        Some(("name", "value")),
        Some("d")
    ));
    assert!(!source_reason_matches(
        "name=value: dx",
        Some(("name", "value")),
        Some("d")
    ));

    let name = "x".repeat(4096);
    let selections = [(name.clone(), "open".to_owned())];
    for detail in [None, Some("d".repeat(4096))] {
        let field = UnitRowField {
            name: name.clone().into(),
            value: UnitRowScalar::ConstrainedEnum("open".into()),
        };
        let mut row = UnitRowItem {
            domain: DetailedCodeQueryDomain::NilnessOperation,
            path: "main.go".into(),
            range: None,
            evidence: None,
            coverage: None,
            fields: vec![field.clone()],
            projected_field_names: Vec::new(),
            unknown_fields: Vec::new(),
            terminal: None,
            provenance: Vec::new(),
            provenance_truncated: false,
        };
        if let Some(detail) = &detail {
            row.fields.push(UnitRowField {
                name: "reason".into(),
                value: UnitRowScalar::String(detail.clone().into()),
            });
        }
        let reference_budget = ExecutionMemoryBudget::unlimited();
        let mut reference_handles = MemoryReservation::new(Arc::clone(&reference_budget));
        let reference = row_may_evidence(
            &row,
            &selections,
            MayEvidencePolicy::PublishAsPossible,
            &reference_budget,
            &mut reference_handles,
        )
        .unwrap();
        assert_eq!(reference.to_finding_reasons().len(), 1);
        let limit = reference_budget.local_live_bytes();
        drop(reference);
        drop(reference_handles);
        assert_eq!(reference_budget.local_live_bytes(), 0);

        row.fields.push(field);
        let budget = ExecutionMemoryBudget::new(limit, None);
        let mut handles = MemoryReservation::new(Arc::clone(&budget));
        let evidence = row_may_evidence(
            &row,
            &selections,
            MayEvidencePolicy::PublishAsPossible,
            &budget,
            &mut handles,
        )
        .unwrap();
        assert_eq!(evidence.to_finding_reasons().len(), 1);
        assert_eq!(budget.local_live_bytes(), limit);
        drop(evidence);
        drop(handles);
        assert_eq!(budget.local_live_bytes(), 0);

        let short = ExecutionMemoryBudget::new(64, None);
        let mut short_handles = MemoryReservation::new(Arc::clone(&short));
        assert!(
            row_may_evidence(
                &row,
                &selections,
                MayEvidencePolicy::PublishAsPossible,
                &short,
                &mut short_handles
            )
            .is_err()
        );
        assert_eq!(short_handles.bytes(), 0);
        assert_eq!(short.local_live_bytes(), 0);
    }
}

#[cfg(test)]
#[test]
#[brokk_bifrost_test_macros::hardwon("#21534: replay cannot publish an empty possible-reason set")]
fn empty_possible_evidence_is_unrepresentable() {
    assert!(FindingCertainty::possible(Vec::new()).is_err());
    assert_eq!(
        MayEvidence::Possible(Vec::new()).publication_failure(),
        Some(MayObligationCause::UnrepresentableReason),
    );
    assert_eq!(MayEvidence::Definite.publication_failure(), None);
    assert_eq!(
        MayEvidence::ReasonOverflow.publication_failure(),
        Some(MayObligationCause::ReasonOverflow)
    );
}

#[cfg(test)]
pub(super) type OracleJoinTuple = (Option<u64>, Option<u64>, bool, bool, bool);

#[cfg(test)]
pub(super) fn oracle_join_snapshot(
    plan: &RelationalPlanIr,
    inputs: &[RelationalInput<'_>],
    target: IrRelationId,
) -> EvalResult<Vec<OracleJoinTuple>> {
    let budget = ExecutionMemoryBudget::unlimited();
    let mut state = EvalState {
        memory_budget: budget,
        limits: plan.limits,
        comparisons: 0,
        limit_exceeded: false,
        relation_wide_limit_exceeded: false,
        memory_budget_refused: false,
        work: RelationalEvaluationWork::default(),
        cancellation: None,
        file_inputs: None,
        owner_proof: None,
        may_evidence: MayEvidencePolicy::PublishAsPossible,
    };
    let by_binding = inputs
        .iter()
        .map(|input| (input.binding.as_str(), input))
        .collect::<HashMap<_, _>>();
    let mut referenced = referenced_columns(plan);
    referenced.insert(IrColumn::new("arg", "argument_index"));
    referenced.insert(IrColumn::new("other", "argument_index"));
    let binding_order = binding_declaration_order(plan);
    let mut relations = Vec::new();
    for relation in &plan.relations {
        let evaluated = evaluate_relation(
            plan,
            relation.id,
            &relations,
            &by_binding,
            &referenced,
            &binding_order,
            &mut state,
        )?;
        relations.push(Some(evaluated));
        if relation.id == target {
            break;
        }
    }
    let relation = relations
        .get(target.index())
        .and_then(Option::as_ref)
        .ok_or_else(|| invalid_plan("oracle target unavailable"))?;
    let left = relation.index_of(&IrColumn::new("arg", "argument_index"));
    let right = relation
        .index_of(&IrColumn::new("other", "argument_index"))
        .or_else(|| relation.index_of(&IrColumn::new("first", "count")));
    let integer = |tuple: &EvalTuple, index: Option<usize>| {
        index.and_then(|index| match tuple.values.get(index) {
            Some(Some(RowScalar::Integer(value))) => Some(*value),
            _ => None,
        })
    };
    Ok(relation
        .tuples
        .iter()
        .map(|tuple| {
            (
                integer(tuple, left),
                integer(tuple, right),
                tuple.witness_sound && tuple.may_evidence.is_definite(),
                tuple.in_all_world,
                tuple.in_none_world,
            )
        })
        .collect())
}
