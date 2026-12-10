use crate::analyzer::semantic_model::model::*;
use brokk_bifrost_core::analyzer::model::CallableArity;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledProcedureSummary {
    pub id: String,
    pub model_id: String,
    pub contract_version: u32,
    pub content_sha256: String,
    pub target: CompiledProcedureTarget,
    pub completeness: Completeness,
    /// Authored claim that this procedure and its transitive behavior do not
    /// write, publish, or escape ordinary program storage, or invoke an
    /// unaccounted callback. Synchronization bookkeeping remains represented
    /// separately.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ordinary_heap_unchanged: bool,
    /// Reviewed claim that this procedure neither synchronizes with
    /// caller-visible memory nor retains caller-visible memory for concurrent
    /// work. It is independent of ordinary-heap preservation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_concurrency_effects: bool,
    /// The author's explicit claim that every implementation outside the
    /// workspace conforms to this summary (#2371). Serialized only when
    /// claimed, so a summary that does not claim it keeps its content digest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub covers_overrides: bool,
    /// The reviewed claim that this procedure has no normal continuation.
    /// Serialized only when true so old compiled bytes and digests stay stable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub normal_continuation_absent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_result_count: Option<u32>,
    pub locations: Vec<CompiledSummaryLocation>,
    pub transfers: Vec<CompiledSummaryTransfer>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_partitions: Vec<NormalResultTransferPartition>,
    pub effects: Vec<CompiledSummaryEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub concurrency_effects: Vec<CompiledConcurrencyEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub returned_callables: Vec<CompiledReturnedCallable>,
    /// Namespaced effect identifiers declared for this exact procedure (#2437).
    /// Serialized only when non-empty, so a summary that declares none keeps the
    /// compiled bytes -- and therefore the shard digests -- it had before the
    /// field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declared_effects: Vec<CompiledDeclaredEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subject_effects: Vec<CompiledSubjectEffect>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_coverage: Vec<CompiledLifecycleCoverage>,
    /// Compiled mirror of the procedure-level operation-precondition review
    /// state. `None` and `Some([])` are intentionally distinct claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preconditions: Option<Vec<CompiledOperationPrecondition>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_contracts: Vec<CompiledResultContract>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub result_use_obligations: Vec<CompiledResultUseObligation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_result_refinements: Vec<CompiledConditionalResultRefinement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditional_indirect_writes: Vec<CompiledConditionalIndirectWrite>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_refinements: Vec<CompiledNormalReturnRefinement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub normal_return_type_refinements: Vec<CompiledNormalReturnTypeRefinement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_decorator_identity: Option<CompiledClassDecoratorIdentity>,
}

impl CompiledProcedureSummary {
    pub fn subject_effects(&self) -> &[CompiledSubjectEffect] {
        &self.subject_effects
    }

    pub fn lifecycle_coverage(&self) -> &[CompiledLifecycleCoverage] {
        &self.lifecycle_coverage
    }
}

/// Whether two compiled summaries make the same flow-observable claims.
pub fn compiled_flow_claims_agree(
    left: &CompiledProcedureSummary,
    right: &CompiledProcedureSummary,
) -> bool {
    left.completeness == right.completeness
        && left.covers_overrides == right.covers_overrides
        && left.normal_continuation_absent == right.normal_continuation_absent
        && left.normal_result_count == right.normal_result_count
        && left.locations == right.locations
        && left.transfers == right.transfers
        && left.effects == right.effects
        && left.concurrency_effects == right.concurrency_effects
        && left.returned_callables == right.returned_callables
        && left.subject_effects == right.subject_effects
        && left.lifecycle_coverage == right.lifecycle_coverage
}

pub use crate::analyzer::semantic_model::model::{
    AuthoredAtomicOperation as CompiledAtomicOperation,
    AuthoredClassDecoratorIdentity as CompiledClassDecoratorIdentity,
    AuthoredClassDecoratorKeyword as CompiledClassDecoratorKeyword,
    AuthoredConcurrencyEffect as CompiledConcurrencyEffect,
    AuthoredCondWaiters as CompiledCondWaiters,
    AuthoredConditionalIndirectWrite as CompiledConditionalIndirectWrite,
    AuthoredConditionalResultRefinement as CompiledConditionalResultRefinement,
    AuthoredCoverageCondition as CompiledCoverageCondition,
    AuthoredCoverageSubject as CompiledCoverageSubject,
    AuthoredDeclaredEffect as CompiledDeclaredEffect, AuthoredEventSet as CompiledEventSet,
    AuthoredIndirectWriteTarget as CompiledIndirectWriteTarget,
    AuthoredLifecycleCoverage as CompiledLifecycleCoverage,
    AuthoredLockCondition as CompiledLockCondition, AuthoredLockMode as CompiledLockMode,
    AuthoredNormalReturnRefinement as CompiledNormalReturnRefinement,
    AuthoredNormalReturnTypeRefinement as CompiledNormalReturnTypeRefinement,
    AuthoredOperationPrecondition as CompiledOperationPrecondition,
    AuthoredPredicateProofEffect as CompiledPredicateProofEffect,
    AuthoredResultContract as CompiledResultContract,
    AuthoredResultMemberContract as CompiledResultMemberContract,
    AuthoredResultPredicate as CompiledResultPredicate,
    AuthoredResultUseObligation as CompiledResultUseObligation,
    AuthoredReturnedCallable as CompiledReturnedCallable,
    AuthoredSubjectEffect as CompiledSubjectEffect, AuthoredSummaryEffect as CompiledSummaryEffect,
    AuthoredSummaryExitKind as CompiledSummaryExitKind,
    AuthoredSummaryInput as CompiledSummaryInput,
    AuthoredSummaryLocation as CompiledSummaryLocation,
    AuthoredSummaryLocationKind as CompiledSummaryLocationKind,
    AuthoredSummaryOutput as CompiledSummaryOutput, AuthoredSummaryPort as CompiledSummaryPort,
    AuthoredSummaryTransfer as CompiledSummaryTransfer,
    AuthoredSyncMapOperation as CompiledSyncMapOperation,
    AuthoredTaskSpawnCondition as CompiledTaskSpawnCondition,
    DeclaredEffectCertainty as CompiledDeclaredEffectCertainty,
    DeclaredEffectTiming as CompiledDeclaredEffectTiming,
    SummaryMoveInvalidation as CompiledSummaryMoveInvalidation,
    SummaryValuePreservation as CompiledSummaryValuePreservation,
    SummaryValueTransfer as CompiledSummaryValueTransfer,
    SummaryValueTransferKind as CompiledSummaryValueTransferKind,
    SummaryValueTransferLimitation as CompiledSummaryValueTransferLimitation,
    SummaryValueTransferLimitationKind as CompiledSummaryValueTransferLimitationKind,
    SummaryValueTransferOperation as CompiledSummaryValueTransferOperation,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompiledProcedureTarget {
    pub path: String,
    pub symbol: String,
    pub has_receiver: bool,
    /// Compiled mirror of the authored target's variadic-tail declaration.
    /// Serialized only when true so existing fixed-arity artifacts keep their
    /// canonical bytes and semantic digests.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub variadic: bool,
    pub parameter_count: u32,
    /// Structured fixed-formal binding shape. Empty preserves legacy exact
    /// arity behavior; populated targets carry every fixed formal in order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub formals: Vec<AuthoredProcedureFormal>,
}

impl CompiledProcedureTarget {
    /// Smallest actual argument count accepted by this declaration shape.
    pub const fn minimum_parameter_count(&self) -> u32 {
        if self.variadic {
            assert!(
                self.parameter_count > 0,
                "validated variadic targets declare their final formal"
            );
            self.parameter_count - 1
        } else {
            self.parameter_count
        }
    }

    /// Compact declaration shape used for applicability checks and indexes.
    pub const fn callable_arity(&self) -> CallableArity {
        CallableArity::new(
            self.minimum_parameter_count() as usize,
            self.parameter_count as usize,
            self.variadic,
        )
    }

    /// Whether an actual call arity is applicable to this declaration shape.
    pub const fn accepts_parameter_count(&self, actual: u32) -> bool {
        self.callable_arity().accepts(actual as usize)
    }
}
