//! Internal relational plan IR, typed validation, coverage envelope, and
//! bounded evaluation for relational assertion policies.
//!
//! Three representations, deliberately separate:
//!
//! * the **source model** (`crate::definition::RelationalAssertionPlan`) is what
//!   an agent authors and what the semantic hash is computed from. Its shape is
//!   frozen by every existing baseline and suppression, so nothing here changes
//!   it;
//! * the **IR** (`ir`) is what is validated and evaluated. It is a dependency
//!   graph of typed operators, and it admits capabilities the syntax cannot
//!   spell yet;
//! * the **evaluation state** (`eval`) is materialized rows, budgets and
//!   coverage. It exists only for the duration of one run.
//!
//! Lowering runs source -> IR (`lower`). Nothing lowers back, and nothing
//! hashes the IR.
//!
//! Tracked by issue #2433.

mod control_reaches;
mod coverage;
mod eval;
mod introspect;
mod ir;
mod lower;
mod occurrence;
mod validate;

pub use coverage::{
    CoverageExtent, CoveragePartition, CoverageRoot, MAX_COVERAGE_PARTITION_ROOTS,
    MAX_RETAINED_RELATIONAL_OBLIGATIONS, RelationCoverage, RelationalInput, RelationalObligation,
    RelationalObligationKind,
};
pub(crate) use coverage::{FilePartitionedCoverage, FilePartitionedInput};
pub use eval::{
    MAX_VIOLATION_REPRESENTATIVE_TUPLES, RelationalAssertionEvaluation,
    RelationalAssertionEvaluationError, RelationalAssertionViolation, RelationalEvaluationWork,
    RelationalViolationRow, VacuousAssertion, evaluate_plan_ir,
};
pub(crate) use eval::{MayEvidencePolicy, evaluate_plan_ir_with_owner_inputs};
pub use introspect::{
    RELATION_SCHEMA_FORMAT, RelationDomainSchema, RelationExpansionSchema, RelationFieldSchema,
    RelationSchemaCatalog, admitted_expansions, relation_domain_schema, relation_schema_catalog,
};
pub use ir::{
    ALL_RQL_RELATION_EXPANSION_STEPS, IrAggregate, IrAggregateOp, IrAssertion, IrColumn,
    IrCompareOp, IrEquiKey, IrField, IrJoinKind, IrLimits, IrOperand, IrOrderedSequence,
    IrOrderedSequencePair, IrPredicate, IrProjection, IrRelation, IrRelationId, IrRelationOp,
    IrSchema, MAX_IR_SET_MEMBERS, RelationalPlanIr, RowScalar, domain_schema,
    expansion_result_domain, query_schema,
};
pub use lower::lower_relational_assertion_plan;
pub(crate) use lower::{
    OwnerJoinProof, prove_owner_join, prove_prepared_relational_source_keys,
    relational_file_partitioning_is_proved,
};
pub(crate) use occurrence::lower_occurrence_assert;
pub use validate::{RelationalAssertionPlanError, validate_limits, validate_plan_ir};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use eval::replay_candidate_ir;
pub(crate) use eval::{ReplayConstraints, ReplayInput, replay_candidate_ir_with_may_evidence};

pub(crate) use eval::evaluate_plan_ir_with_budget;

pub(crate) use control_reaches::ControlReachesPlan;
#[cfg(test)]
pub(crate) use control_reaches::EndpointInput;
