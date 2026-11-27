use std::{cmp::Ordering, error::Error, fmt, hash::Hash, mem::size_of_val, sync::Arc};

use crate::taint::TaintClassSet;

use crate::ordering::{compare_call_sites as compare_calls, compare_points, compare_procedures};

use crate::analyzer::semantic::{
    AbstractLocation, AbstractObject, AccessPath, AccessPathRoot, AccessPathTail, AccessSelector,
    CallArgumentEndpoint, CallBinding, CallBindings, CallSiteHandle, CallSiteId,
    CallStorageRelationIndex, CallStorageSharing, CallWrittenMember, CallableTarget,
    CallableTargetResolution, CandidateCoverage, ControlEdgeKind, DeclarationLocator,
    DeclarationSegmentKind, DispatchBoundary, DispatchBoundaryKind, EvidenceCompleteness,
    IcfgEdgeKind, IndexSelector, LengthDelimitedDigest, LogicalGapHandle, MemoryLocationId,
    MemoryLocationKind, ObjectCardinality, OracleCallContext, OracleLimits, ProcedureHandle,
    ProcedurePortHandle, ProcedurePortKind, ProgramPointHandle, ProgramPointId, ProofStatus,
    SemanticArtifact, SemanticArtifactKey, SemanticCapability, SemanticEffect, SemanticGapId,
    SemanticGapImpact, SemanticGapKind, SemanticGapSubject, SemanticLocator, SemanticValueKind,
    StableDigest, ValueFlowEndpoint, ValueFlowKind, ValueFlowRelationKind, ValueFlowSnapshot,
    ValueTransfer, argument_shares_storage_with_formal, direct_formal_store_fields,
};
use crate::dataflow::{
    CuratedCallModel, CuratedCallModelFingerprint, ExternalSemanticSummarySet,
    ExternalSummaryCallShape, ExternalSummaryOrigin, ExternalSummarySetFingerprint,
    MAX_SUMMARY_BOUNDARY_BINDINGS, SemanticInputStatus, SemanticProcedureSummary, SummaryBoundary,
    SummaryBoundaryKind, SummaryDataflowResult, SummaryEffect, SummaryEffectKey, SummaryEvidence,
    SummaryExitKind, SummaryOrigin, SummaryPort, SummaryTransfer, SummaryWitness,
    SummaryWitnessStepKind, UnmodeledCallBehavior,
};
use crate::flow_state::procedure_public_digest;
use crate::hash::{HashMap, HashSet};
use brokk_bifrost_analysis::analyzer::semantic::ids::{
    push_declaration_shape, push_evidence_completeness, push_proof_status,
};
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::{
    is_same_event_supplement, joins_same_event_alternatives, procedure_infeasible_points,
    same_event_rule,
};

use crate::analyzer::semantic::workspace_oracle::{GapOpenness, classify_gap_openness};

use super::model::push_summary_identity;
use super::{
    ValueFlowCarrier, ValueFlowCarrierId, ValueFlowCarrierKey, ValueFlowEventKey,
    ValueFlowModelError, ValueFlowObservationPhase, ValueFlowSinkId, ValueFlowSinkSpec,
    ValueFlowSourceId, ValueFlowSourceListId, ValueFlowSourceLists, ValueFlowSourceSpec,
    ValueFlowSources,
};

/// Target-directed binding of an external summary's formal ports to one call.
#[derive(Clone, Copy, Default)]
pub struct SummaryCallBinding<'a> {
    shape: ExternalSummaryCallShape<'a>,
    has_receiver: bool,
    receiver_adjustment: bool,
}

/// The caller-side actual one summary formal binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SummaryCallActual {
    /// The call's receiver, which a reduced-form extension call passes as the
    /// static method's formal 0.
    Receiver,
    /// The call's written argument at this index.
    Argument(usize),
}

impl<'a> SummaryCallBinding<'a> {
    pub fn new(target: &SemanticLocator, shape: ExternalSummaryCallShape<'a>) -> Self {
        Self {
            receiver_adjustment: false,
            shape,
            has_receiver: target
                .declaration()
                .segments()
                .last()
                .is_some_and(|segment| segment.kind() == DeclarationSegmentKind::Method),
        }
    }

    /// Bind an admitted Identity receiver call to the original owned version.
    /// The transfer itself is still applied by the ordinary summary interpreter.
    pub fn receiver_adjustment() -> Self {
        Self {
            shape: ExternalSummaryCallShape::default(),
            has_receiver: true,
            receiver_adjustment: true,
        }
    }

    pub fn is_receiver_adjustment(self) -> bool {
        self.receiver_adjustment
    }

    /// The call actual that binds `formal`, or `None` when no actual does.
    pub fn parameter_actual(self, call: &CallSiteHandle, formal: u32) -> Option<SummaryCallActual> {
        if self.shape.receiver_binds_first_formal && formal == 0 {
            return Some(SummaryCallActual::Receiver);
        }
        actual_argument_index_for_formal(formal, self.shape.actual_to_formal)
            .and_then(|actual| call.target_argument_index(self.has_receiver, actual))
            .map(SummaryCallActual::Argument)
    }

    /// The caller value that binds `formal`.
    pub fn parameter_value(
        self,
        call: &CallSiteHandle,
        formal: u32,
    ) -> Option<crate::analyzer::semantic::ValueId> {
        let row = call.procedure().semantics().call_site(call.id())?;
        match self.parameter_actual(call, formal)? {
            SummaryCallActual::Receiver => row.receiver,
            SummaryCallActual::Argument(index) => row.arguments.get(index).map(|arg| arg.value),
        }
    }

    /// Whether a mapped call leaves `formal` without an actual, as a call that
    /// omits a defaulted parameter does.
    pub fn omits_formal(self, call: &CallSiteHandle, formal: u32) -> bool {
        self.shape.actual_to_formal.is_some() && self.parameter_actual(call, formal).is_none()
    }

    pub fn receiver_value(
        self,
        call: &CallSiteHandle,
    ) -> Option<crate::analyzer::semantic::ValueId> {
        call.target_receiver_value(self.has_receiver)
    }
}

pub const MAX_VALUE_FLOW_CARRIERS: usize = 262_144;
pub const MAX_VALUE_FLOW_RELATIONS: usize = 1_000_000;
pub const MAX_VALUE_FLOW_SOURCES: usize = 65_536;
pub const MAX_VALUE_FLOW_SINKS: usize = 65_536;
const DEFAULT_VALUE_FLOW_ACCESS_PATH: usize = 8;
const FALLBACK_COMPONENT_SUMMARY_IDENTITY: &[u8] =
    b"bifrost-value-flow-fallback-component-summary-identity-v1";

/// Remove selected source facts from one carrier while traversing one exact
/// intraprocedural edge.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueFlowEdgeKillSpec {
    pub point: ProgramPointHandle,
    pub target: ProgramPointId,
    pub kind: ControlEdgeKind,
    pub carrier: ValueFlowCarrier,
    pub sources: ValueFlowSourceListId,
    /// Optional taint-label narrowing; None removes all labels of the selected sources.
    pub labels: Option<TaintClassSet>,
}

/// One policy-authored point-local carrier relation.
///
/// The relation is deliberately separate from the analyzer snapshot: policy
/// transforms add topology between two already-structured carriers, but do
/// not claim that the language adapter observed that topology in the body.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueFlowLocalRuleSpec {
    point: ProgramPointHandle,
    source: ValueFlowCarrier,
    target: ValueFlowCarrier,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
}

impl ValueFlowLocalRuleSpec {
    pub const fn new(
        point: ProgramPointHandle,
        source: ValueFlowCarrier,
        target: ValueFlowCarrier,
        proof: ProofStatus,
        completeness: EvidenceCompleteness,
    ) -> Self {
        Self {
            point,
            source,
            target,
            proof,
            completeness,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundValueFlowEdgeKill {
    pub carrier: ValueFlowCarrierId,
    pub sources: ValueFlowSourceListId,
    pub labels: Option<TaintClassSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EdgeKillKey {
    point: ProgramPointHandle,
    target: ProgramPointId,
    kind: ControlEdgeKind,
}

#[derive(Debug, Clone, Default)]
struct EdgeKillIndex {
    by_edge: HashMap<EdgeKillKey, Box<[BoundValueFlowEdgeKill]>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValueFlowPlanLimits {
    pub(super) max_carriers: usize,
    max_relations: usize,
    max_sources: usize,
    max_sinks: usize,
    pub(super) max_access_path: usize,
}

impl ValueFlowPlanLimits {
    /// Maximum retained component path depth.
    pub const fn max_access_path(&self) -> usize {
        self.max_access_path
    }

    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn with_max_carriers_for_test(mut self, maximum: usize) -> Self {
        self.max_carriers = maximum;
        self
    }

    /// The most sinks one plan observes.
    pub const fn max_sinks(&self) -> usize {
        self.max_sinks
    }
}

impl Default for ValueFlowPlanLimits {
    fn default() -> Self {
        Self {
            max_carriers: MAX_VALUE_FLOW_CARRIERS,
            max_relations: MAX_VALUE_FLOW_RELATIONS,
            max_sources: MAX_VALUE_FLOW_SOURCES,
            max_sinks: MAX_VALUE_FLOW_SINKS,
            max_access_path: DEFAULT_VALUE_FLOW_ACCESS_PATH,
        }
    }
}

/// One discovered oracle payload and the semantic outcome that produced it.
#[derive(Debug, Clone)]
pub struct ValueFlowInput<T> {
    value: T,
    status: SemanticInputStatus,
}

impl<T> ValueFlowInput<T> {
    pub const fn new(value: T, status: SemanticInputStatus) -> Self {
        Self { value, status }
    }

    pub const fn value(&self) -> &T {
        &self.value
    }

    pub const fn status(&self) -> SemanticInputStatus {
        self.status
    }

    pub fn into_parts(self) -> (T, SemanticInputStatus) {
        (self.value, self.status)
    }

    pub(crate) fn merge_status(&mut self, other: SemanticInputStatus) {
        self.status = self.status.merge(other);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct LocalFlowRule {
    pub point: ProgramPointHandle,
    pub event_index: u32,
    pub kind: ValueFlowRelationKind,
    pub transfer: Option<ValueTransfer>,
    pub source: ValueFlowCarrierId,
    pub target: ValueFlowCarrierId,
    pub proof: ProofStatus,
    pub completeness: EvidenceCompleteness,
    /// This topology was injected by a policy-local transform. Taint attaches
    /// label rewriting to this exact relation instead of to a carrier phase.
    pub policy_local: bool,
    /// The heap oracle certified this store as a strong update (#2444), so a
    /// client may replace rather than join the facts at `target`.
    pub strong_update: bool,
    /// Independent native proof of a direct, unexposed lexical-cell overwrite.
    pub direct_cell_overwrite: bool,
    /// Another rule of the same event already writes `target`, so this rule is
    /// a simultaneous alternative that joins instead of killing it again.
    /// Derived from the sorted rule list by `mark_same_event_joins`.
    pub joins_same_event_alternative: bool,
}

/// One point-local rule as the flow clients read it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LocalRuleView {
    pub event_index: u32,
    pub source: ValueFlowCarrierId,
    pub target: ValueFlowCarrierId,
    pub kind: ValueFlowRelationKind,
    pub transfer: Option<ValueTransfer>,
    /// The rule's own evidence is proven and complete.
    pub complete: bool,
    /// Whether a policy-local transform owns this exact relation.
    pub policy_local: bool,
    /// The store this rule publishes overwrites `target` outright (#2444).
    pub strong_update: bool,
    /// Independent native proof of a direct, unexposed lexical-cell overwrite.
    pub direct_cell_overwrite: bool,
    /// The rule is a same-event alternative that joins at `target`.
    pub joins_same_event_alternative: bool,
}

fn local_rule_view(rule: &LocalFlowRule) -> LocalRuleView {
    LocalRuleView {
        event_index: rule.event_index,
        source: rule.source,
        target: rule.target,
        kind: rule.kind,
        transfer: rule.transfer,
        complete: matches!(rule.proof, ProofStatus::Proven)
            && matches!(rule.completeness, EvidenceCompleteness::Complete),
        policy_local: rule.policy_local,
        strong_update: rule.strong_update,
        direct_cell_overwrite: rule.direct_cell_overwrite,
        joins_same_event_alternative: rule.joins_same_event_alternative,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CallFlowRuleKind {
    Call,
    NormalReturn,
    ExceptionalReturn,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowLocalSummaryRule {
    point: ProgramPointId,
    event_index: u32,
    kind: ValueFlowRelationKind,
    transfer: Option<ValueTransfer>,
    source: ValueFlowCarrierKey,
    target: ValueFlowCarrierKey,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    policy_local: bool,
    /// Part of the identity: two plans that disagree about whether a store
    /// kills its target do not compute the same summary.
    strong_update: bool,
    direct_cell_overwrite: bool,
    joins_same_event_alternative: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowCallSummaryRule {
    call: CallSiteId,
    callee_artifact: SemanticArtifactKey,
    callee_declaration: DeclarationLocator,
    kind: CallFlowRuleKind,
    transfer: Option<ValueTransfer>,
    source: ValueFlowCarrierKey,
    target: ValueFlowCarrierKey,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowCuratedModelSummaryRule {
    call: CallSiteId,
    model: CuratedCallModelFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowFallbackSummaryRule {
    call: CallSiteId,
    inputs: Box<[ValueFlowCarrierKey]>,
    reachable_components: Box<[StableDigest]>,
    normal_output: Option<ValueFlowCarrierKey>,
    exceptional_output: Option<ValueFlowCarrierKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowLocationBindingSummaryRule {
    call: CallSiteId,
    port: SummaryPort,
    carrier: Option<ValueFlowCarrierKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowEdgeKillSummaryRule {
    point: ProgramPointId,
    target: ProgramPointId,
    kind: ControlEdgeKind,
    carrier: ValueFlowCarrierKey,
    sources: Box<[ValueFlowEventKey]>,
    labels: Option<TaintClassSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowConditionalSourceSummaryRule {
    point: ProgramPointId,
    phase: ValueFlowObservationPhase,
    key: ValueFlowEventKey,
    carrier: ValueFlowCarrierKey,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    triggers: Box<[ValueFlowEventKey]>,
}

/// Stable, procedure-local value-flow identity used by reusable client summaries.
///
/// Ordinary source, sink, sanitizer, and transform matching are intentionally
/// absent; clients add those independently according to their invalidation
/// contract. Conditional sources are included because their trigger relation
/// changes transfer behavior.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ValueFlowCarrierSummaryIdentity {
    unmodeled_call_behavior: UnmodeledCallBehavior,
    external_summaries: Box<[ExternalSummarySetFingerprint]>,
    fallback_globals: Box<[ValueFlowCarrierKey]>,
    has_snapshot: bool,
    payload_projection: Option<StableDigest>,
    local_rules: Box<[ValueFlowLocalSummaryRule]>,
    call_rules: Box<[ValueFlowCallSummaryRule]>,
    curated_models: Box<[ValueFlowCuratedModelSummaryRule]>,
    fallback_rules: Box<[ValueFlowFallbackSummaryRule]>,
    location_bindings: Box<[ValueFlowLocationBindingSummaryRule]>,
    conditional_sources: Box<[ValueFlowConditionalSourceSummaryRule]>,
    edge_kills: Box<[ValueFlowEdgeKillSummaryRule]>,
}

/// Canonical query-local source-selective behavior needed to partition
/// reusable entries. It includes guard edge kills and source activations whose
/// membership depends on the incoming source.
#[derive(Debug, Clone)]
pub(crate) struct ValueFlowSourceBehaviorIdentity {
    conditional_sources: Box<[ValueFlowConditionalSourceSummaryRule]>,
    edge_kills: Box<[ValueFlowEdgeKillSummaryRule]>,
}

impl ValueFlowSourceBehaviorIdentity {
    pub(crate) fn work_units(&self) -> usize {
        1usize
            .saturating_add(self.conditional_sources.len())
            .saturating_add(self.edge_kills.len())
    }

    pub(crate) fn fingerprint(
        &self,
        procedure: &crate::analyzer::semantic::SemanticLocator,
        source: &ValueFlowEventKey,
    ) -> StableDigest {
        let mut digest =
            LengthDelimitedDigest::new(b"bifrost-value-flow-source-selective-behavior-v2");
        push_summary_len(&mut digest, self.conditional_sources.len());
        for row in &self.conditional_sources {
            digest.push(b"conditional_source");
            digest.push(&row.point.get().to_le_bytes());
            digest.push(match row.phase {
                ValueFlowObservationPhase::BeforeEffects => b"before_effects",
                ValueFlowObservationPhase::AfterEffects => b"after_effects",
            });
            push_summary_event(&mut digest, &row.key, Some(procedure));
            push_summary_carrier(&mut digest, &row.carrier, Some(procedure));
            push_proof_status(&mut digest, &row.proof);
            push_evidence_completeness(&mut digest, &row.completeness);
            push_summary_len(&mut digest, row.triggers.len());
            push_summary_bool(&mut digest, row.triggers.binary_search(source).is_ok());
        }
        push_summary_len(&mut digest, self.edge_kills.len());
        for kill in &self.edge_kills {
            digest.push(&kill.point.get().to_le_bytes());
            digest.push(&kill.target.get().to_le_bytes());
            digest.push(kill.kind.label().as_bytes());
            push_summary_carrier(&mut digest, &kill.carrier, Some(procedure));
            push_summary_bool(&mut digest, kill.sources.binary_search(source).is_ok());
            push_edge_kill_labels(&mut digest, kill.labels.as_ref());
        }
        digest.finish()
    }
}

impl ValueFlowCarrierSummaryIdentity {
    /// Whether this procedure's transfer relation can distinguish entry
    /// sources. Callers propagate this bit through their dependency closure.
    pub(crate) fn has_source_selective_edge_kills(&self) -> bool {
        !self.edge_kills.is_empty() || !self.conditional_sources.is_empty()
    }
    pub(crate) fn procedure_local_fingerprint(
        &self,
        procedure: &crate::analyzer::semantic::SemanticLocator,
    ) -> StableDigest {
        self.fingerprint_with(procedure, None)
    }

    #[cfg(test)]
    pub(crate) fn fallback_component_reference_count(&self) -> usize {
        self.fallback_rules.iter().fold(0usize, |total, rule| {
            total.saturating_add(rule.reachable_components.len())
        })
    }

    /// Procedure-local carrier identity with entry-parametric source events
    /// removed from edge-kill membership. Sources declared by this procedure
    /// or a transitive callee remain exact internal transfer semantics.
    pub(crate) fn procedure_closure_fingerprint(
        &self,
        procedure: &crate::analyzer::semantic::SemanticLocator,
        internal_source_owners: &HashMap<
            ValueFlowEventKey,
            crate::analyzer::semantic::SemanticLocator,
        >,
    ) -> StableDigest {
        self.fingerprint_with(procedure, Some(internal_source_owners))
    }

    pub(crate) fn edge_kill_sources(&self) -> impl Iterator<Item = &ValueFlowEventKey> {
        self.edge_kills
            .iter()
            .flat_map(|kill| kill.sources.iter())
            .chain(
                self.conditional_sources
                    .iter()
                    .flat_map(|source| source.triggers.iter()),
            )
    }

    /// Source-parametric transfer behavior at this procedure's guard edges.
    ///
    /// Exact source event identity selects membership but is never hashed. The
    /// result therefore groups distinct callers and classes when they take the
    /// same normalized set of kill loci, while rotating when an adapter edit
    /// changes which arm kills the source.
    pub(crate) fn source_behavior_identity(&self) -> ValueFlowSourceBehaviorIdentity {
        ValueFlowSourceBehaviorIdentity {
            conditional_sources: self.conditional_sources.clone(),
            edge_kills: self.edge_kills.clone(),
        }
    }

    fn fingerprint_with(
        &self,
        procedure: &crate::analyzer::semantic::SemanticLocator,
        internal_source_owners: Option<
            &HashMap<ValueFlowEventKey, crate::analyzer::semantic::SemanticLocator>,
        >,
    ) -> StableDigest {
        let domain: &[u8] = if internal_source_owners.is_some() {
            b"bifrost-value-flow-procedure-closure-summary-identity-v8"
        } else {
            b"bifrost-value-flow-procedure-local-summary-identity-v6"
        };
        let mut digest = LengthDelimitedDigest::new(domain);
        if let Some(identity) = self.payload_projection {
            digest.push(b"selected-payload-projection");
            digest.push(identity.as_bytes());
        }
        digest.push(self.unmodeled_call_behavior.label().as_bytes());
        push_summary_len(&mut digest, self.external_summaries.len());
        for summary in &self.external_summaries {
            digest.push(summary.as_bytes());
        }
        push_summary_len(&mut digest, self.fallback_globals.len());
        for carrier in &self.fallback_globals {
            push_summary_carrier(&mut digest, carrier, Some(procedure));
        }
        push_summary_bool(&mut digest, self.has_snapshot);

        push_summary_len(&mut digest, self.local_rules.len());
        for rule in &self.local_rules {
            digest.push(b"local_rule");
            digest.push(&rule.point.get().to_le_bytes());
            digest.push(&rule.event_index.to_le_bytes());
            push_relation_kind(&mut digest, rule.kind);
            push_value_transfer(&mut digest, rule.transfer);
            push_summary_carrier(&mut digest, &rule.source, Some(procedure));
            push_summary_carrier(&mut digest, &rule.target, Some(procedure));
            push_proof_status(&mut digest, &rule.proof);
            push_evidence_completeness(&mut digest, &rule.completeness);
            if rule.policy_local {
                digest.push(b"policy-local");
            }
            push_summary_bool(&mut digest, rule.strong_update);
            push_summary_bool(&mut digest, rule.direct_cell_overwrite);
            push_summary_bool(&mut digest, rule.joins_same_event_alternative);
        }

        push_summary_len(&mut digest, self.call_rules.len());
        for rule in &self.call_rules {
            digest.push(b"call_rule");
            digest.push(&rule.call.get().to_le_bytes());
            digest.push(
                rule.callee_artifact
                    .procedure_environment_fingerprint()
                    .as_bytes(),
            );
            push_declaration_shape(&mut digest, &rule.callee_declaration);
            digest.push(match rule.kind {
                CallFlowRuleKind::Call => b"call",
                CallFlowRuleKind::NormalReturn => b"normal_return",
                CallFlowRuleKind::ExceptionalReturn => b"exceptional_return",
            });
            push_value_transfer(&mut digest, rule.transfer);
            push_summary_carrier(&mut digest, &rule.source, Some(procedure));
            push_summary_carrier(&mut digest, &rule.target, Some(procedure));
            push_proof_status(&mut digest, &rule.proof);
            push_evidence_completeness(&mut digest, &rule.completeness);
        }

        push_summary_len(&mut digest, self.curated_models.len());
        for rule in &self.curated_models {
            digest.push(b"curated_model");
            digest.push(&rule.call.get().to_le_bytes());
            digest.push(rule.model.as_bytes());
        }

        push_summary_len(&mut digest, self.fallback_rules.len());
        for rule in &self.fallback_rules {
            digest.push(b"fallback_rule");
            digest.push(&rule.call.get().to_le_bytes());
            push_summary_len(&mut digest, rule.inputs.len());
            for input in &rule.inputs {
                push_summary_carrier(&mut digest, input, Some(procedure));
            }
            push_summary_len(&mut digest, rule.reachable_components.len());
            for component in &rule.reachable_components {
                digest.push(component.as_bytes());
            }
            push_optional_carrier(&mut digest, rule.normal_output.as_ref(), Some(procedure));
            push_optional_carrier(
                &mut digest,
                rule.exceptional_output.as_ref(),
                Some(procedure),
            );
        }

        push_summary_len(&mut digest, self.location_bindings.len());
        for binding in &self.location_bindings {
            digest.push(b"location_binding");
            digest.push(&binding.call.get().to_le_bytes());
            push_summary_port(&mut digest, &binding.port);
            push_optional_carrier(&mut digest, binding.carrier.as_ref(), Some(procedure));
        }

        push_summary_len(&mut digest, self.conditional_sources.len());
        for source in &self.conditional_sources {
            digest.push(b"conditional_source");
            digest.push(&source.point.get().to_le_bytes());
            digest.push(match source.phase {
                ValueFlowObservationPhase::BeforeEffects => b"before_effects",
                ValueFlowObservationPhase::AfterEffects => b"after_effects",
            });
            push_summary_event(&mut digest, &source.key, Some(procedure));
            push_summary_carrier(&mut digest, &source.carrier, Some(procedure));
            push_proof_status(&mut digest, &source.proof);
            push_evidence_completeness(&mut digest, &source.completeness);
            let triggers = source
                .triggers
                .iter()
                .filter(|trigger| {
                    internal_source_owners.is_none_or(|owners| owners.contains_key(*trigger))
                })
                .collect::<Vec<_>>();
            push_summary_len(&mut digest, triggers.len());
            for trigger in triggers {
                let source_procedure = internal_source_owners
                    .and_then(|owners| owners.get(trigger))
                    .or(Some(procedure));
                push_summary_event(&mut digest, trigger, source_procedure);
            }
        }

        // Runtime transfer unions source membership for duplicate structural
        // kill rows. Canonicalize that same algebra before hashing, especially
        // because removing external entry sources can make previously distinct
        // rows identical.
        let mut normalized_kills = Vec::<(
            ProgramPointId,
            ProgramPointId,
            ControlEdgeKind,
            &ValueFlowCarrierKey,
            Option<&TaintClassSet>,
            Vec<&ValueFlowEventKey>,
        )>::new();
        for kill in &self.edge_kills {
            let sources = kill
                .sources
                .iter()
                .filter(|source| {
                    internal_source_owners.is_none_or(|owners| owners.contains_key(source))
                })
                .collect::<Vec<_>>();
            if let Some((point, target, kind, carrier, labels, retained)) =
                normalized_kills.last_mut()
                && *point == kill.point
                && *target == kill.target
                && *kind == kill.kind
                && *carrier == &kill.carrier
                && *labels == kill.labels.as_ref()
            {
                retained.extend(sources);
                retained.sort_unstable();
                retained.dedup();
            } else {
                normalized_kills.push((
                    kill.point,
                    kill.target,
                    kill.kind,
                    &kill.carrier,
                    kill.labels.as_ref(),
                    sources,
                ));
            }
        }
        push_summary_len(&mut digest, normalized_kills.len());
        for (point, target, kind, carrier, labels, sources) in normalized_kills {
            digest.push(b"edge_kill");
            digest.push(&point.get().to_le_bytes());
            digest.push(&target.get().to_le_bytes());
            digest.push(kind.label().as_bytes());
            push_summary_carrier(&mut digest, carrier, Some(procedure));
            push_edge_kill_labels(&mut digest, labels);
            // An external source arrives as the reusable entry placeholder;
            // its exact membership is keyed by that entry's behavior
            // partition. Internal sources remain fixed procedure semantics
            // and therefore retain their exact local identities here.
            push_summary_len(&mut digest, sources.len());
            for source in sources {
                let source_procedure = internal_source_owners
                    .and_then(|owners| owners.get(source))
                    .unwrap_or(procedure);
                push_summary_event(&mut digest, source, Some(source_procedure));
            }
        }
        digest.finish()
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        let local = size_of_val(self.local_rules.as_ref()).saturating_add(
            self.local_rules.iter().fold(0usize, |total, rule| {
                total
                    .saturating_add(rule.source.retained_bytes())
                    .saturating_add(rule.target.retained_bytes())
                    .saturating_add(rule.proof.retained_heap_bytes())
                    .saturating_add(rule.completeness.retained_heap_bytes())
            }),
        );
        let calls = size_of_val(self.call_rules.as_ref()).saturating_add(
            self.call_rules.iter().fold(0usize, |total, rule| {
                total
                    .saturating_add(rule.callee_artifact.path().as_str().len())
                    .saturating_add(crate::dataflow::declaration_locator_heap_bytes(
                        &rule.callee_declaration,
                    ))
                    .saturating_add(rule.source.retained_bytes())
                    .saturating_add(rule.target.retained_bytes())
                    .saturating_add(rule.proof.retained_heap_bytes())
                    .saturating_add(rule.completeness.retained_heap_bytes())
            }),
        );
        let fallbacks = size_of_val(self.fallback_rules.as_ref()).saturating_add(
            self.fallback_rules.iter().fold(0usize, |total, rule| {
                total
                    .saturating_add(size_of_val(rule.inputs.as_ref()))
                    .saturating_add(
                        rule.inputs
                            .iter()
                            .map(ValueFlowCarrierKey::retained_bytes)
                            .fold(0usize, usize::saturating_add),
                    )
                    .saturating_add(size_of_val(rule.reachable_components.as_ref()))
                    .saturating_add(
                        rule.normal_output
                            .as_ref()
                            .map_or(0, ValueFlowCarrierKey::retained_bytes),
                    )
                    .saturating_add(
                        rule.exceptional_output
                            .as_ref()
                            .map_or(0, ValueFlowCarrierKey::retained_bytes),
                    )
            }),
        );
        let location_bindings = size_of_val(self.location_bindings.as_ref()).saturating_add(
            self.location_bindings
                .iter()
                .map(|binding| {
                    binding
                        .carrier
                        .as_ref()
                        .map_or(0, ValueFlowCarrierKey::retained_bytes)
                })
                .fold(0usize, usize::saturating_add),
        );
        let edge_kills = size_of_val(self.edge_kills.as_ref()).saturating_add(
            self.edge_kills
                .iter()
                .map(|kill| {
                    kill.carrier
                        .retained_bytes()
                        .saturating_add(size_of_val(kill.sources.as_ref()))
                        .saturating_add(
                            kill.labels
                                .as_ref()
                                .map_or(0, TaintClassSet::retained_heap_bytes),
                        )
                        .saturating_add(
                            kill.sources
                                .iter()
                                .map(ValueFlowEventKey::retained_bytes)
                                .fold(0usize, usize::saturating_add),
                        )
                })
                .fold(0usize, usize::saturating_add),
        );
        let conditional_sources = size_of_val(self.conditional_sources.as_ref()).saturating_add(
            self.conditional_sources
                .iter()
                .map(|source| {
                    source
                        .key
                        .retained_bytes()
                        .saturating_add(source.carrier.retained_bytes())
                        .saturating_add(source.proof.retained_heap_bytes())
                        .saturating_add(source.completeness.retained_heap_bytes())
                        .saturating_add(size_of_val(source.triggers.as_ref()))
                        .saturating_add(
                            source
                                .triggers
                                .iter()
                                .map(ValueFlowEventKey::retained_bytes)
                                .fold(0usize, usize::saturating_add),
                        )
                })
                .fold(0usize, usize::saturating_add),
        );
        std::mem::size_of::<Self>()
            .saturating_add(local)
            .saturating_add(calls)
            .saturating_add(size_of_val(self.curated_models.as_ref()))
            .saturating_add(size_of_val(self.external_summaries.as_ref()))
            .saturating_add(size_of_val(self.fallback_globals.as_ref()))
            .saturating_add(
                self.fallback_globals
                    .iter()
                    .map(ValueFlowCarrierKey::retained_bytes)
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(fallbacks)
            .saturating_add(location_bindings)
            .saturating_add(conditional_sources)
            .saturating_add(edge_kills)
    }
}

fn push_summary_len(digest: &mut LengthDelimitedDigest, len: usize) {
    digest.push(
        &u64::try_from(len)
            .expect("value-flow summary collection length fits in u64")
            .to_le_bytes(),
    );
}

fn push_summary_bool(digest: &mut LengthDelimitedDigest, value: bool) {
    digest.push(&[u8::from(value)]);
}

fn fallback_component_fingerprint(
    component: usize,
    procedure: &crate::analyzer::semantic::SemanticLocator,
    locations: &FallbackLocationIndex,
    carrier_keys: &[ValueFlowCarrierKey],
) -> StableDigest {
    let mut targets = locations
        .by_component
        .get(&component)
        .into_iter()
        .flatten()
        .map(|carrier| &carrier_keys[carrier.index()])
        .collect::<Vec<_>>();
    targets.sort_unstable();
    targets.dedup();
    let mut digest = LengthDelimitedDigest::new(FALLBACK_COMPONENT_SUMMARY_IDENTITY);
    push_summary_len(&mut digest, targets.len());
    for target in targets {
        push_summary_carrier(&mut digest, target, Some(procedure));
    }
    digest.finish()
}

fn push_optional_carrier(
    digest: &mut LengthDelimitedDigest,
    carrier: Option<&ValueFlowCarrierKey>,
    procedure: Option<&crate::analyzer::semantic::SemanticLocator>,
) {
    match carrier {
        Some(carrier) => {
            digest.push(b"some");
            push_summary_carrier(digest, carrier, procedure);
        }
        None => digest.push(b"none"),
    }
}

fn push_summary_carrier(
    digest: &mut LengthDelimitedDigest,
    carrier: &ValueFlowCarrierKey,
    procedure: Option<&crate::analyzer::semantic::SemanticLocator>,
) {
    push_summary_identity(digest, carrier, procedure);
}

fn push_summary_event(
    digest: &mut LengthDelimitedDigest,
    event: &ValueFlowEventKey,
    procedure: Option<&crate::analyzer::semantic::SemanticLocator>,
) {
    push_summary_identity(digest, event, procedure);
}

fn relation_kind_label(kind: ValueFlowRelationKind) -> &'static [u8] {
    match kind {
        ValueFlowRelationKind::Assignment => b"assignment",
        ValueFlowRelationKind::OwnershipUnknown => b"ownership_unknown",
        ValueFlowRelationKind::Parameter => b"parameter",
        ValueFlowRelationKind::Receiver => b"receiver",
        ValueFlowRelationKind::NormalReturn => b"normal_return",
        ValueFlowRelationKind::ExceptionalReturn => b"exceptional_return",
        ValueFlowRelationKind::Allocation => b"allocation",
        ValueFlowRelationKind::MemoryLoad => b"memory_load",
        ValueFlowRelationKind::MemoryStore => b"memory_store",
        ValueFlowRelationKind::Capture => b"capture",
        ValueFlowRelationKind::HandlerBinding => b"handler_binding",
        ValueFlowRelationKind::ContainerCollapse => b"container_collapse",
        ValueFlowRelationKind::LanguageDefined => b"language_defined",
    }
}

fn push_relation_kind(digest: &mut LengthDelimitedDigest, kind: ValueFlowRelationKind) {
    digest.push(relation_kind_label(kind));
}

fn push_value_transfer(digest: &mut LengthDelimitedDigest, transfer: Option<ValueTransfer>) {
    use crate::analyzer::semantic::{
        MoveInvalidation, TransferKind, TransferOperation, ValuePreservation,
    };

    let Some(transfer) = transfer else {
        digest.push(b"no_transfer");
        return;
    };
    digest.push(b"transfer");
    match transfer.kind {
        TransferKind::Copy => digest.push(b"copy"),
        TransferKind::AggregateCopy => digest.push(b"aggregate_copy"),
        TransferKind::Move { invalidation } => {
            digest.push(b"move");
            digest.push(match invalidation {
                MoveInvalidation::Invalidated => b"invalidated",
                MoveInvalidation::Unknown => b"unknown",
            });
        }
        TransferKind::Conversion { preservation } => {
            digest.push(b"conversion");
            digest.push(match preservation {
                ValuePreservation::Identity => b"identity",
                ValuePreservation::Preserving => b"preserving",
                ValuePreservation::Changing => b"changing",
            });
        }
        TransferKind::Boxing => digest.push(b"boxing"),
        TransferKind::Unboxing => digest.push(b"unboxing"),
    }
    match transfer.operation {
        TransferOperation::None => digest.push(b"no_operation"),
        TransferOperation::CallSite(call) => {
            digest.push(b"call_site_operation");
            digest.push(&call.get().to_le_bytes());
        }
        TransferOperation::CallArgumentConversion(conversion) => {
            digest.push(b"call_argument_conversion_operation");
            digest.push(conversion.as_bytes());
        }
        TransferOperation::ValueCarrierAdaptation(adaptation) => {
            digest.push(b"value_carrier_adaptation_operation");
            digest.push(adaptation.as_bytes());
        }
        TransferOperation::Unknown => digest.push(b"unknown_operation"),
    }
}

fn push_summary_port(digest: &mut LengthDelimitedDigest, port: &SummaryPort) {
    match port {
        SummaryPort::Receiver => digest.push(b"receiver"),
        SummaryPort::Parameter(ordinal) => {
            digest.push(b"parameter");
            digest.push(&ordinal.to_le_bytes());
        }
        SummaryPort::NormalReturn => digest.push(b"normal_return"),
        SummaryPort::IndexedNormalReturn(ordinal) => {
            digest.push(b"indexed_normal_return");
            digest.push(&ordinal.to_le_bytes());
        }
        SummaryPort::ExceptionalReturn => digest.push(b"exceptional_return"),
        SummaryPort::Capture(location) => {
            digest.push(b"capture");
            digest.push(location.as_bytes());
        }
        SummaryPort::Heap(location) => {
            digest.push(b"heap");
            digest.push(location.as_bytes());
        }
        SummaryPort::Projected { root, path } => {
            assert!(
                root.projection().is_none(),
                "summary projection roots cannot be nested"
            );
            digest.push(b"projected");
            push_summary_port(digest, root);
            digest.push(format!("{path:?}").as_bytes());
        }
    }
}

/// Classify a snapshot's residual openness (#1952). `Blocked(Some(...))`
/// retains the first relevant producer gap; `Blocked(None)` means a required
/// capability is unavailable without one scoped gap. `Refinable(residual)`
/// means every relevant gap is either discharged or a call-target refinement
/// gap, and lists the calls without complete bindings (empty when the plan's
/// own bindings answer them all).
enum SnapshotOpenness {
    Refinable(Vec<CallSiteHandle>),
    Blocked(Option<(LogicalGapHandle, SemanticCapability)>),
}

#[allow(clippy::too_many_arguments)]
fn classify_snapshot_openness<'snapshot>(
    snapshot: &ValueFlowSnapshot,
    binding_complete: &HashMap<CallSiteHandle, bool>,
    bindings: &[ValueFlowInput<CallBindings>],
    snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
    limits: ValueFlowPlanLimits,
    sources: &[ValueFlowSourceSpec],
    sinks: &[ValueFlowSinkSpec],
    caller_origins: &mut CallerOriginIndexes<'snapshot>,
    region_dependencies: &std::cell::OnceCell<
        Result<HashSet<ValueFlowCarrier>, ValueFlowPlanError>,
    >,
    resolved_external_calls: &HashSet<CallSiteHandle>,
    status: SemanticInputStatus,
    incomplete_causes: &mut Vec<ValueFlowIncompleteCause>,
) -> SnapshotOpenness {
    let procedure = snapshot.procedure();
    let mut blocked = None;
    let infeasible = procedure_infeasible_points(procedure.semantics());
    if snapshot.member_receivers().iter().any(|receiver| {
        !receiver.selection_is_complete()
            && procedure
                .semantics()
                .call_site(receiver.call().id())
                .is_some_and(|call| infeasible.binary_search(&call.point).is_err())
    }) {
        blocked = Some(None);
    }
    // A typed gap may outrank an unproven retained relation in the oracle's
    // top-level outcome, but refining that gap does not prove the relation.
    // Preserve the relation's independent quality floor before considering
    // whether the typed gaps can be discharged by this plan (#2835).
    if snapshot
        .relations()
        .iter()
        .any(|relation| !relation.is_proven_complete())
    {
        blocked = Some(None);
    }
    // The snapshot's workspace host already ran the bounded Go package proof.
    // A shadowed or undecided builtin cannot be refined into a complete call.
    if snapshot.has_unproven_go_builtin_assumptions() {
        blocked = Some(None);
    }
    // A relation may be missing from the list (a stored member of a returned
    // join), and no gap names it, so refining the gaps cannot make the
    // relations complete.
    if snapshot.relations_may_be_missing() {
        blocked = Some(None);
    }
    if crate::analyzer::semantic::workspace_oracle::value_flow_capabilities_are_open(procedure) {
        blocked = Some(None);
    }
    let abort_user_code = crate::analyzer::semantic::workspace_oracle::abort_paths_run_user_code(
        procedure.semantics(),
    );
    let relevant_value_gaps = relevant_value_gap_carriers(snapshot, sources, sinks);
    let no_dependencies = HashSet::default();
    let requested_dependencies =
        if procedure.semantics().gaps().iter().any(|gap| {
            gap.discharge == crate::analyzer::semantic::SemanticGapDischarge::DataDependency
        }) || procedure.semantics().points().iter().any(|point| {
            point
                .events
                .iter()
                .any(|event| event.effect == SemanticEffect::MemoryInterference)
        }) {
            match region_dependencies
                .get_or_init(|| requested_data_dependencies(snapshots, bindings, sources, sinks))
            {
                Ok(dependencies) => dependencies,
                Err(_) => return SnapshotOpenness::Blocked(None),
            }
        } else {
            &no_dependencies
        };
    if snapshot_has_unknown_memory_dependency(snapshot, requested_dependencies) {
        blocked.get_or_insert(None);
    }
    let mut residual = Vec::new();
    for logical in procedure.semantics().logical_gaps() {
        let gap = logical.base;
        let classification = classify_gap_openness(procedure.semantics(), logical, abort_user_code);
        if matches!(
            classification,
            GapOpenness::Irrelevant | GapOpenness::Discharged
        ) {
            continue;
        }
        if logical.member.is_none()
            && parameter_index_gap_is_refined_by_call_bindings(
                snapshot,
                gap,
                bindings,
                snapshots,
                limits,
                caller_origins,
            )
        {
            continue;
        }
        // A refinement call whose handle does not resolve takes the same path
        // as a gap with no refinement call.
        let refinement_call = match classification {
            GapOpenness::RefinementCall(call) => procedure.call_site_handle(call),
            _ => None,
        };
        match refinement_call {
            Some(call) => {
                if !resolved_external_calls.is_empty() && resolved_external_calls.contains(&call) {
                    continue;
                }
                if !binding_complete.get(&call).copied().unwrap_or(false)
                    && !residual.contains(&call)
                {
                    incomplete_causes.push(ValueFlowIncompleteCause::CallResolution {
                        call: call.clone(),
                        status,
                    });
                    residual.push(call);
                }
            }
            // Not a call-target refinement gap. It still does not have to
            // block this snapshot: a gap of any other capability (for
            // example `FieldMemory`, #2538/#2545) can be proven discharged
            // by a predicate that needs query-time analyzer access this
            // pure re-derivation does not have. `snapshot` itself already
            // ran that predicate while it was materialized
            // (`WorkspaceSemanticOracle::procedure_relations`'s own-gap
            // sweep) and recorded the answer; trust it here rather than
            // either duplicating every such predicate or treating every
            // non-refinement gap as permanently blocking. A gap this
            // snapshot did *not* prove discharged still blocks discovery,
            // while the sweep retains later relevant causes independently.
            None if snapshot.gap_is_discharged(logical.key()) => {}
            None if logical.member.is_none()
                && value_obligation_is_unrelated(snapshot, gap, requested_dependencies) => {}
            None if logical.member.is_none()
                && value_call_gap_is_local_dead_end(snapshot, gap, &relevant_value_gaps) => {}
            None => {
                let handle = procedure
                    .logical_gap_handle(logical.key())
                    .expect("a snapshot gap remains live in its procedure");
                incomplete_causes.push(ValueFlowIncompleteCause::SemanticGap {
                    gap: handle.clone(),
                    capability: gap.capability,
                    status,
                });
                blocked.get_or_insert(Some((handle, gap.capability)));
            }
        }
    }
    match blocked {
        Some(gap) => SnapshotOpenness::Blocked(gap),
        None => SnapshotOpenness::Refinable(residual),
    }
}

/// Refine only the parameter-backed constant-index partition that an exact
/// caller binding models. The canonical-index marker alone remains the narrow
/// #2831 proof; this additional discharge requires every entered call to bind
/// the exact formal to one complete structured caller origin.
fn parameter_index_gap_is_refined_by_call_bindings<'snapshot>(
    snapshot: &ValueFlowSnapshot,
    gap: &crate::analyzer::semantic::SemanticGap,
    bindings: &[ValueFlowInput<CallBindings>],
    snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
    limits: ValueFlowPlanLimits,
    caller_origins: &mut CallerOriginIndexes<'snapshot>,
) -> bool {
    if gap.discharge != crate::analyzer::semantic::SemanticGapDischarge::CanonicalIndexIdentity {
        return false;
    }
    let crate::analyzer::semantic::SemanticGapSubject::MemoryLocation(location) = gap.subject
    else {
        return false;
    };
    let Some(crate::analyzer::semantic::MemoryLocationKind::Index {
        base,
        constant_index: Some(_),
        ..
    }) = snapshot
        .procedure()
        .semantics()
        .memory_location(location)
        .map(|location| &location.kind)
    else {
        return false;
    };

    let mut pending = vec![*base];
    let mut visited = HashSet::default();
    let mut ordinal = None;
    while let Some(current) = pending.pop() {
        if !visited.insert(current) {
            continue;
        }
        if let Some(crate::analyzer::semantic::SemanticValueKind::Parameter {
            ordinal: current_ordinal,
            ..
        }) = snapshot
            .procedure()
            .semantics()
            .value(current)
            .map(|value| &value.kind)
            && ordinal
                .replace(*current_ordinal)
                .is_some_and(|old| old != *current_ordinal)
        {
            return false;
        }
        for point in snapshot.procedure().semantics().points() {
            for event in &point.events {
                match event.effect {
                    SemanticEffect::Assignment { target, value } if target == current => {
                        pending.push(value);
                    }
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Local
                            | ValueFlowKind::AddressOf
                            | ValueFlowKind::BackingStore { .. }
                            | ValueFlowKind::Parameter,
                        source,
                        target,
                    } if target == current => pending.push(source),
                    _ => {}
                }
            }
        }
    }
    let Some(ordinal) = ordinal else {
        return false;
    };

    let matching = bindings
        .iter()
        .filter(|input| input.value().callee().durable_key() == snapshot.procedure().durable_key())
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return false;
    }
    let path_limits = call_location_oracle_limits(limits.max_access_path);
    matching.into_iter().all(|input| {
        let binding = input.value();
        if !input.status().is_complete()
            || binding.coverage() != CandidateCoverage::Exhaustive
            || binding.context().was_truncated()
            || !matches!(binding.candidate().proof(), ProofStatus::Proven)
            || !matches!(
                binding.candidate().completeness(),
                EvidenceCompleteness::Complete
            )
        {
            return false;
        }
        let caller_snapshot = snapshot_for_procedure(snapshots, binding.call().procedure());
        let actuals = binding.bindings().iter().flat_map(|binding| match binding {
            CallBinding::ArgumentGroup(group) => group
                .mappings()
                .iter()
                .filter(|mapping| {
                    mapping.value().preserves_reference_identity()
                        && matches!(
                            mapping.value().formal().kind(),
                            ProcedurePortKind::Parameter { ordinal: actual } if actual == ordinal
                        )
                })
                .map(|mapping| {
                    (
                        mapping.value().actual(),
                        mapping.proof(),
                        mapping.completeness(),
                    )
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        });
        let actuals = actuals.collect::<Vec<_>>();
        actuals.len() == 1
            && matches!(actuals[0].1, ProofStatus::Proven)
            && matches!(actuals[0].2, EvidenceCompleteness::Complete)
            && {
                let origins = caller_storage_origins(
                    actuals[0].0,
                    caller_snapshot,
                    limits.max_carriers,
                    path_limits,
                    caller_origins,
                );
                !origins.incomplete
                    && origins.origins.len() == 1
                    && origins.origins[0].location.path().is_exact()
                    && matches!(origins.origins[0].proof, ProofStatus::Proven)
                    && matches!(
                        origins.origins[0].completeness,
                        EvidenceCompleteness::Complete
                    )
            }
    })
}

/// The value carriers whose incomplete semantics can affect a selected source
/// or sink, or escape this procedure through a port, memory location, or call
/// operand.
///
/// Build the reverse closure once per snapshot rather than walking every
/// relation once per gap. The seed set is conservative at every boundary: a
/// value passed to a call or projected onto heap/port state stays relevant even
/// when this plan has no local sink for it (#2600).
fn relevant_value_gap_carriers(
    snapshot: &ValueFlowSnapshot,
    sources: &[ValueFlowSourceSpec],
    sinks: &[ValueFlowSinkSpec],
) -> HashSet<ValueFlowCarrier> {
    let mut predecessors: HashMap<ValueFlowCarrier, Vec<ValueFlowCarrier>> = HashMap::default();
    let mut pending = sources
        .iter()
        .map(|source| source.carrier().clone())
        .chain(sinks.iter().map(|sink| sink.carrier().clone()))
        .collect::<Vec<_>>();
    for relation in snapshot.relations() {
        let source = ValueFlowCarrier::from(&relation.source);
        let target = ValueFlowCarrier::from(&relation.target);
        if matches!(
            source,
            ValueFlowCarrier::Port(_) | ValueFlowCarrier::Location(_)
        ) {
            pending.push(source.clone());
        }
        if matches!(
            target,
            ValueFlowCarrier::Port(_) | ValueFlowCarrier::Location(_)
        ) {
            pending.push(target.clone());
        }
        predecessors.entry(target).or_default().push(source);
    }
    for call in snapshot.procedure().semantics().call_sites() {
        pending.extend(
            std::iter::once(call.callee)
                .chain(call.receiver)
                .chain(call.arguments.iter().map(|argument| argument.value))
                .filter_map(|value| snapshot.procedure().value_handle(value))
                .map(ValueFlowCarrier::for_value),
        );
    }

    let mut reached = HashSet::default();
    while let Some(carrier) = pending.pop() {
        if !reached.insert(carrier.clone()) {
            continue;
        }
        if let Some(sources) = predecessors.get(&carrier) {
            pending.extend(sources.iter().cloned());
        }
    }
    reached
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DataDependencyNode {
    Carrier(ValueFlowCarrier),
    Call(CallSiteHandle),
}

fn append_snapshot_dependencies(
    snapshot: &ValueFlowSnapshot,
    predecessors: &mut HashMap<DataDependencyNode, Vec<DataDependencyNode>>,
) {
    for relation in snapshot.relations() {
        predecessors
            .entry(DataDependencyNode::Carrier(ValueFlowCarrier::from(
                &relation.target,
            )))
            .or_default()
            .push(DataDependencyNode::Carrier(ValueFlowCarrier::from(
                &relation.source,
            )));
    }
    for call in snapshot.procedure().semantics().call_sites() {
        let call_node = DataDependencyNode::Call(
            snapshot
                .procedure()
                .call_site_handle(call.id)
                .expect("retained call remains live"),
        );
        predecessors.entry(call_node.clone()).or_default().extend(
            std::iter::once(call.callee)
                .chain(call.receiver)
                .chain(call.arguments.iter().map(|argument| argument.value))
                .filter_map(|value| snapshot.procedure().value_handle(value))
                .map(ValueFlowCarrier::for_value)
                .map(DataDependencyNode::Carrier),
        );
        for result in call.normal_result_values() {
            if let Some(result) = snapshot.procedure().value_handle(result) {
                predecessors
                    .entry(DataDependencyNode::Carrier(ValueFlowCarrier::for_value(
                        result,
                    )))
                    .or_default()
                    .push(call_node.clone());
            }
        }
    }
}

fn walk_data_dependencies(
    predecessors: &HashMap<DataDependencyNode, Vec<DataDependencyNode>>,
    roots: impl IntoIterator<Item = ValueFlowCarrier>,
) -> HashSet<ValueFlowCarrier> {
    let mut pending = roots
        .into_iter()
        .map(DataDependencyNode::Carrier)
        .collect::<Vec<_>>();
    let mut reached = HashSet::default();
    while let Some(node) = pending.pop() {
        if reached.insert(node.clone())
            && let Some(inputs) = predecessors.get(&node)
        {
            pending.extend(inputs.iter().cloned());
        }
    }
    reached
        .into_iter()
        .filter_map(|node| match node {
            DataDependencyNode::Carrier(carrier) => Some(carrier),
            DataDependencyNode::Call(_) => None,
        })
        .collect()
}

/// A requested load whose shared content can have changed at an await. This
/// completeness check also covers absence answers with no active taint fact.
pub(crate) fn snapshot_has_unknown_memory_dependency(
    snapshot: &ValueFlowSnapshot,
    dependencies: &HashSet<ValueFlowCarrier>,
) -> bool {
    if dependencies.is_empty() {
        return false;
    }
    let ownership = crate::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(
        snapshot.procedure(),
    );
    let semantics = snapshot.procedure().semantics();
    let affected =
        crate::analyzer::semantic::workspace_oracle::memory_interference_successors(semantics);
    snapshot.relations().iter().any(|relation| {
        let ValueFlowEndpoint::Location(location) = &relation.source else {
            return false;
        };
        let interfered = affected.contains(&relation.point.id())
            || semantics.point(relation.point.id()).is_some_and(|point| {
                point
                    .events
                    .iter()
                    .take(relation.event_index as usize)
                    .any(|event| event.effect == SemanticEffect::MemoryInterference)
            });
        interfered
            && dependencies.contains(&ValueFlowCarrier::from(&relation.source))
            && ownership.may_modify(location)
    })
}

pub(crate) fn snapshot_data_dependencies(
    snapshot: &ValueFlowSnapshot,
    roots: impl IntoIterator<Item = ValueFlowCarrier>,
) -> HashSet<ValueFlowCarrier> {
    let mut predecessors = HashMap::default();
    append_snapshot_dependencies(snapshot, &mut predecessors);
    walk_data_dependencies(&predecessors, roots)
}

/// Requested data dependencies, conservatively treating every call result as
/// dependent on every operand. This does not discharge a memory/control gap.
fn requested_data_dependencies(
    snapshots: &[ValueFlowInput<ValueFlowSnapshot>],
    bindings: &[ValueFlowInput<CallBindings>],
    sources: &[ValueFlowSourceSpec],
    sinks: &[ValueFlowSinkSpec],
) -> Result<HashSet<ValueFlowCarrier>, ValueFlowPlanError> {
    let mut predecessors = HashMap::default();
    for input in snapshots {
        append_snapshot_dependencies(input.value(), &mut predecessors);
    }
    for binding in bindings {
        visit_call_rule_bindings(binding.value(), |_, source, target, _, _, _| {
            predecessors
                .entry(DataDependencyNode::Carrier(target))
                .or_default()
                .push(DataDependencyNode::Carrier(source));
            Ok(())
        })?;
    }
    Ok(walk_data_dependencies(
        &predecessors,
        sources
            .iter()
            .map(|row| row.carrier().clone())
            .chain(sinks.iter().map(|row| row.carrier().clone())),
    ))
}

fn value_obligation_is_unrelated(
    snapshot: &ValueFlowSnapshot,
    gap: &crate::analyzer::semantic::SemanticGap,
    relevant: &HashSet<ValueFlowCarrier>,
) -> bool {
    if gap.discharge != crate::analyzer::semantic::SemanticGapDischarge::DataDependency {
        return false;
    }
    let SemanticGapSubject::Value(value) = gap.subject else {
        return false;
    };
    snapshot
        .procedure()
        .value_handle(value)
        .is_some_and(|value| !relevant.contains(&ValueFlowCarrier::for_value(value)))
}

/// Whether a value-scoped call-semantics gap is trapped in unobserved local
/// values. Other capabilities, including callable-reference construction, keep
/// their existing fail-closed behavior even when their subject looks dead.
fn value_call_gap_is_local_dead_end(
    snapshot: &ValueFlowSnapshot,
    gap: &crate::analyzer::semantic::SemanticGap,
    relevant: &HashSet<ValueFlowCarrier>,
) -> bool {
    if gap.capability != crate::analyzer::semantic::SemanticCapability::Calls {
        return false;
    }
    let SemanticGapSubject::Value(value) = gap.subject else {
        return false;
    };
    let Some(value) = snapshot.procedure().value_handle(value) else {
        debug_assert!(false, "validated gap subject must name a live value");
        return false;
    };
    if gap.discharge == crate::analyzer::semantic::SemanticGapDischarge::DataDependency {
        return false;
    }
    !relevant.contains(&ValueFlowCarrier::for_value(value))
}

fn summary_evidence_is_proven_complete(evidence: &SummaryEvidence) -> bool {
    evidence
        .alternatives()
        .iter()
        .any(|alternative| alternative.quality().is_proven() && alternative.quality().is_complete())
}

/// The labels a sanitize effect removes on the `input`-to-`output` transfer, or
/// an empty slice when no sanitize effect names that exact port pair (#1923).
/// A summary declares at most one sanitize per port pair, so the first match
/// is the answer.
fn sanitize_removed_labels<'a>(
    effects: &'a [SummaryEffect],
    input: &SummaryPort,
    output: &SummaryPort,
) -> &'a [Box<str>] {
    effects
        .iter()
        .find_map(|effect| match effect.key() {
            SummaryEffectKey::Sanitize {
                input: sanitize_input,
                output: sanitize_output,
                removed,
            } if sanitize_input == input && sanitize_output == output => Some(removed.as_ref()),
            _ => None,
        })
        .unwrap_or(&[])
}

/// How strong a dispatch boundary's proof must be for it to count as fully
/// modeled.
///
/// `execution_result_complete` asks with `Derived`: a boundary is modeled only
/// when the solver derived a proof for it. The `ProvenBySummary` completion
/// tier (#1916) asks the weaker question with `AcceptAuthoredComplete` -- would
/// the run be complete if an authored-complete external procedure summary were
/// accepted as closing its boundary, even though `bind_compiled_procedure_summaries`
/// deliberately stamps that boundary's proof authored rather than derived. The
/// relaxation touches only the external-summary branch; a curated model, a
/// limit, a continuation, or a partial summary is unaffected.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SummaryProofRequirement {
    Derived,
    AcceptAuthoredComplete,
}

/// How one summary transfer input binds at a concrete call.
///
/// Constants deliberately have no value-flow carrier: no caller fact can flow
/// into a literal. A transfer sourced by such a parameter is therefore an
/// empty, vacuously modeled transfer rather than a missing-model gap (#2455).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SummaryInputBinding {
    Carrier(ValueFlowCarrierId),
    VacuousConstant,
    /// An exact constructor binding proves that this optional or variadic
    /// formal received no caller argument, so no caller fact enters it.
    OmittedArgument,
    /// The call names a live value for this port, but the plan retains no
    /// carrier for it. No caller fact can enter through the port, and no fact
    /// the transfer would produce at it can be observed, so the transfer is
    /// vacuous over this plan's carriers rather than a missing-model gap
    /// (#3406). Distinct from `Unbound`, where the port has no value at all
    /// and the model genuinely does not describe this call.
    CarrierlessValue,
    Unbound,
}

/// One dispatch boundary closed by an authored-complete external summary
/// (#2342).
///
/// A run that concludes `ProvenBySummary` because of such a closure is trusting
/// an authored claim to model an external target. When the dispatch result also
/// retained a residual arm, the claim describes that target's whole target set,
/// not only its behavior. The run records which claim it was in both cases: the
/// call whose boundary was closed, the exact target the summary was selected by,
/// and the summary's authored origin -- model id, content hash, and contract
/// version. A consumer rendering the run can state what proved the closure
/// instead of reporting an unexplained conclusion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoredArmClosure {
    call: CallSiteHandle,
    context: OracleCallContext,
    target: SemanticLocator,
    origin: ExternalSummaryOrigin,
}

impl AuthoredArmClosure {
    /// Exact caller context whose boundary the authored claim discharged.
    pub const fn call_context(&self) -> &OracleCallContext {
        &self.context
    }

    /// The call whose dispatch boundary this closure discharged.
    pub const fn call(&self) -> &CallSiteHandle {
        &self.call
    }

    /// The exact target the discharging summary was selected by.
    pub const fn target(&self) -> &SemanticLocator {
        &self.target
    }

    /// The authored identity of the discharging summary.
    pub const fn origin(&self) -> &ExternalSummaryOrigin {
        &self.origin
    }

    pub(crate) fn retained_heap_bytes(&self) -> usize {
        super::semantic_locator_heap_bytes(&self.target)
            .saturating_add(self.origin.model().as_str().len())
            .saturating_add(size_of_val(self.context.calls()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CallFlowRule {
    pub context: OracleCallContext,
    pub call: CallSiteHandle,
    pub callee: ProcedureHandle,
    pub kind: CallFlowRuleKind,
    /// Optional proven conversion annotation on a value-dependence edge.
    /// Absence does not prove an identity conversion or transport heap aliases.
    pub transfer: Option<ValueTransfer>,
    pub source: ValueFlowCarrierId,
    pub target: ValueFlowCarrierId,
    pub proof: ProofStatus,
    pub completeness: EvidenceCompleteness,
}

/// A call-location rule before its endpoints receive dense plan-local IDs.
///
/// Keeping this intermediate form lets projected locations participate in the
/// same carrier and relation limits as snapshot rows. It also means a path is
/// never synthesized after `carrier_ids` has been assigned, where a forgotten
/// endpoint would otherwise become a partial, unindexed transfer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PendingCallFlowRule {
    context: OracleCallContext,
    call: CallSiteHandle,
    callee: ProcedureHandle,
    kind: CallFlowRuleKind,
    source: ValueFlowCarrier,
    target: ValueFlowCarrier,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
}

#[derive(Debug, Clone)]
pub(super) struct CallerOrigin {
    pub(super) location: AbstractLocation,
    pub(super) proof: ProofStatus,
    pub(super) completeness: EvidenceCompleteness,
}

#[derive(Debug, Default)]
pub(super) struct CallerOriginSearch {
    pub(super) origins: Vec<CallerOrigin>,
    pub(super) incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct CallFallbackProfile {
    call: CallSiteHandle,
    inputs: Box<[ValueFlowCarrierId]>,
    reachable_components: Box<[usize]>,
    normal_output: Option<ValueFlowCarrierId>,
    exceptional_output: Option<ValueFlowCarrierId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BoundaryTransferApplication {
    pub modeled: bool,
    pub complete: bool,
    pub abstained: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundBoundaryTransfer {
    pub target: ValueFlowCarrierId,
    /// Exact selected summary/model record fingerprint at transfer binding time.
    pub model_fingerprint: Option<StableDigest>,
    pub proven_complete: bool,
    /// A complete, exactly bound authored summary closes this transfer. It
    /// is an authored claim, never source-derived proof.
    pub authored_complete: bool,
    /// Stable labels a matching sanitize effect removes on this modeled
    /// transfer (#1923). It is empty for a plain flow-through. When this
    /// transfer's own input was composed from a sibling transfer's output on
    /// the same call (#2567), this is the *union* of every sanitize
    /// encountered along the composed path, not only this transfer's own
    /// effect -- see `visit_modeled_transfers` for why that union is exactly
    /// equivalent to chaining `TaintEdgeFunction::kill` once per hop. Owned
    /// (not borrowed) because a composed path's label set does not live
    /// inside any single transfer's own effect record. The taint client
    /// resolves these labels against its run universe and composes a kill.
    pub removed_labels: Vec<Box<str>>,
}

/// One curated transfer model after its selector has been bound to a live
/// semantic call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowCuratedCallModel {
    call: CallSiteHandle,
    model: CuratedCallModel,
}

/// Structured binding from a summary heap/capture port to one live bounded
/// value-flow carrier at a call site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowSummaryLocationBinding {
    call: CallSiteHandle,
    port: SummaryPort,
    carrier: ValueFlowCarrier,
}

impl ValueFlowSummaryLocationBinding {
    pub fn new(call: CallSiteHandle, port: SummaryPort, carrier: ValueFlowCarrier) -> Self {
        Self {
            call,
            port,
            carrier,
        }
    }
}

/// One proven returned-callable association: a call whose result is exactly
/// one local closure, and the environment slots that closure captured.
///
/// The producing call returned the callable, and the closure's creation in the
/// producing procedure bound each listed slot. The slots are the closure's own
/// memory locations -- the same identities its body reads and writes through
/// its capture ports -- so a consumer knows that this callable's closed-over
/// storage stays live for as long as the callable itself does. Because the
/// callable escapes through the producing call's result, that storage also
/// survives the call's normal return: a plan can connect each capture port
/// across that return edge without re-deriving which callable the result
/// names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueFlowReturnedCallable {
    producer: CallSiteHandle,
    producer_callee: ProcedureHandle,
    closure: ProcedureHandle,
    captures: Box<[MemoryLocationId]>,
}

impl ValueFlowReturnedCallable {
    pub fn new(
        producer: CallSiteHandle,
        producer_callee: ProcedureHandle,
        closure: ProcedureHandle,
        captures: Vec<MemoryLocationId>,
    ) -> Self {
        Self {
            producer,
            producer_callee,
            closure,
            captures: captures.into_boxed_slice(),
        }
    }

    /// The call whose result supplied the callable value.
    pub const fn producer(&self) -> &CallSiteHandle {
        &self.producer
    }

    /// The procedure the producing call resolved to.
    pub const fn producer_callee(&self) -> &ProcedureHandle {
        &self.producer_callee
    }

    /// The local callable body the returned value names.
    pub const fn closure(&self) -> &ProcedureHandle {
        &self.closure
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BoundSummaryLocationBinding {
    call: CallSiteHandle,
    port: SummaryPort,
    // None explicitly keeps an unproven receiver storage port unbound.
    carrier: Option<ValueFlowCarrierId>,
}

impl ValueFlowCuratedCallModel {
    pub fn new(call: CallSiteHandle, model: CuratedCallModel) -> Self {
        Self { call, model }
    }

    pub const fn model(&self) -> &CuratedCallModel {
        &self.model
    }
}

/// How one snapshot input participates in discovery completeness (#1952).
///
/// `Refinable` records a snapshot left `Unknown` only by call-target
/// refinement gaps whose calls have no complete binding in this plan. Such a
/// snapshot does not make discovery complete by itself, but an execution
/// result that fully models exactly those calls (a complete external summary
/// or curated model closing their boundaries) answers the same gaps, so
/// `execution_result_complete` treats it as closed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum SnapshotDiscovery {
    Complete,
    Refinable {
        calls: Box<[CallSiteHandle]>,
    },
    Incomplete {
        gap: Option<(LogicalGapHandle, SemanticCapability)>,
    },
}

/// Derived once from the identity-bound, aligned snapshot domain. Duplicate
/// durable procedures are complete only when every matching discovery is
/// Complete. Split the durable tuple so callbacks borrow the artifact key;
/// only construction owns keys, with no semantic artifact pins.
type SnapshotProcedureCompleteness = HashMap<
    (
        crate::analyzer::semantic::ProcedureId,
        crate::analyzer::semantic::ProcedureInterpretation,
    ),
    bool,
>;

#[derive(Debug)]
struct SnapshotCompletenessIndex {
    by_artifact: HashMap<SemanticArtifactKey, SnapshotProcedureCompleteness>,
    #[cfg(test)]
    construction_visits: usize,
    #[cfg(test)]
    owned_artifact_keys: usize,
    #[cfg(test)]
    lookups: std::sync::atomic::AtomicUsize,
}

impl Clone for SnapshotCompletenessIndex {
    fn clone(&self) -> Self {
        Self {
            by_artifact: self.by_artifact.clone(),
            #[cfg(test)]
            construction_visits: self.construction_visits,
            #[cfg(test)]
            owned_artifact_keys: self.owned_artifact_keys,
            #[cfg(test)]
            lookups: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl SnapshotCompletenessIndex {
    fn new(procedures: &[ProcedureHandle], discoveries: &[SnapshotDiscovery]) -> Self {
        assert_eq!(
            procedures.len(),
            discoveries.len(),
            "snapshot quality alignment"
        );
        let mut by_artifact: HashMap<_, SnapshotProcedureCompleteness> = HashMap::default();
        #[cfg(test)]
        let mut construction_visits = 0;
        #[cfg(test)]
        let mut owned_artifact_keys = 0;
        for (procedure, discovery) in procedures.iter().zip(discoveries) {
            #[cfg(test)]
            {
                construction_visits += 1;
            }
            let artifact = procedure.artifact().key();
            if !by_artifact.contains_key(artifact) {
                #[cfg(test)]
                {
                    owned_artifact_keys += 1;
                }
                by_artifact.insert(artifact.clone(), HashMap::default());
            }
            let complete = matches!(discovery, SnapshotDiscovery::Complete);
            by_artifact
                .get_mut(artifact)
                .expect("inserted artifact")
                .entry((procedure.id(), procedure.interpretation()))
                .and_modify(|previous| *previous &= complete)
                .or_insert(complete);
        }
        Self {
            by_artifact,
            #[cfg(test)]
            construction_visits,
            #[cfg(test)]
            owned_artifact_keys,
            #[cfg(test)]
            lookups: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn is_complete(&self, procedure: &ProcedureHandle) -> bool {
        self.is_complete_key(
            procedure.artifact().key(),
            procedure.id(),
            procedure.interpretation(),
        )
    }

    fn is_complete_key(
        &self,
        artifact: &SemanticArtifactKey,
        procedure: crate::analyzer::semantic::ProcedureId,
        interpretation: crate::analyzer::semantic::ProcedureInterpretation,
    ) -> bool {
        #[cfg(test)]
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.by_artifact
            .get(artifact)
            .and_then(|procedures| procedures.get(&(procedure, interpretation)))
            .copied()
            .unwrap_or(false)
    }

    #[cfg(test)]
    fn lookup_count(&self) -> usize {
        self.lookups.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn retained_heap_bytes(&self) -> usize {
        crate::analyzer::semantic::service::retained_hash_table_bytes::<(
            SemanticArtifactKey,
            SnapshotProcedureCompleteness,
        )>(self.by_artifact.capacity())
        .saturating_add(
            self.by_artifact
                .iter()
                .map(|(artifact, procedures)| {
                    crate::analyzer::semantic::service::retained_hash_table_bytes::<(
                        (
                            crate::analyzer::semantic::ProcedureId,
                            crate::analyzer::semantic::ProcedureInterpretation,
                        ),
                        bool,
                    )>(procedures.capacity())
                    .saturating_add(artifact.path().as_str().len())
                    .saturating_add(artifact.adapter().name().len())
                })
                .fold(0usize, usize::saturating_add),
        )
    }

    fn retained_heap(&self, heap: &mut crate::analyzer::store::cache_budget::RetainedHeap) {
        heap.map(&self.by_artifact);
        for (artifact, procedures) in &self.by_artifact {
            heap.map(procedures);
            heap.owned_slice(artifact.path().as_str().as_bytes());
            heap.owned_slice(artifact.adapter().name().as_bytes());
        }
    }
}

/// Exact call lookup derived from admitted binding pairs and the incomplete
/// ledger. Positions retain authoritative first-seen order and duplicates;
/// keys only add Arc references to artifacts already pinned by those inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CallBindingTargets {
    positions: Box<[usize]>,
    complete: bool,
}

#[derive(Debug)]
struct CallBindingIndex {
    by_call: HashMap<CallSiteHandle, CallBindingTargets>,
    #[cfg(test)]
    construction_pair_visits: usize,
    #[cfg(test)]
    construction_ledger_visits: usize,
    #[cfg(test)]
    target_examinations: std::sync::atomic::AtomicUsize,
}

impl Clone for CallBindingIndex {
    fn clone(&self) -> Self {
        Self {
            by_call: self.by_call.clone(),
            #[cfg(test)]
            construction_pair_visits: self.construction_pair_visits,
            #[cfg(test)]
            construction_ledger_visits: self.construction_ledger_visits,
            #[cfg(test)]
            target_examinations: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl CallBindingIndex {
    fn new(pairs: &[(CallSiteHandle, ProcedureHandle)], incomplete: &[CallSiteHandle]) -> Self {
        let mut calls: HashMap<CallSiteHandle, (Vec<usize>, bool)> = HashMap::default();
        #[cfg(test)]
        let mut construction_pair_visits = 0;
        #[cfg(test)]
        let mut construction_ledger_visits = 0;
        for (position, (call, _)) in pairs.iter().enumerate() {
            #[cfg(test)]
            {
                construction_pair_visits += 1;
            }
            calls
                .entry(call.clone())
                .or_insert_with(|| (Vec::new(), true))
                .0
                .push(position);
        }
        for call in incomplete {
            #[cfg(test)]
            {
                construction_ledger_visits += 1;
            }
            if let Some((_, complete)) = calls.get_mut(call) {
                *complete = false;
            }
        }
        Self {
            by_call: calls
                .into_iter()
                .map(|(call, (positions, complete))| {
                    (
                        call,
                        CallBindingTargets {
                            positions: positions.into_boxed_slice(),
                            complete,
                        },
                    )
                })
                .collect(),
            #[cfg(test)]
            construction_pair_visits,
            #[cfg(test)]
            construction_ledger_visits,
            #[cfg(test)]
            target_examinations: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    fn target_examination_count(&self) -> usize {
        self.target_examinations
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn retained_heap_bytes(&self) -> usize {
        crate::analyzer::semantic::service::retained_hash_table_bytes::<(
            CallSiteHandle,
            CallBindingTargets,
        )>(self.by_call.capacity())
        .saturating_add(
            self.by_call
                .values()
                .map(|targets| size_of_val(targets.positions.as_ref()))
                .fold(0usize, usize::saturating_add),
        )
    }

    fn retained_heap(&self, heap: &mut crate::analyzer::store::cache_budget::RetainedHeap) {
        heap.map(&self.by_call);
        for targets in self.by_call.values() {
            heap.owned_slice(targets.positions.as_ref());
        }
    }
}

/// A discovery input that prevented `discovery_complete` (#1952). The plan
/// retains the first cause separately in deterministic input order (sorted
/// snapshots, then sorted bindings, then sources, then sinks), alongside its
/// canonical inventory of encountered relevant causes.
///
/// The cause keeps the typed `SemanticInputStatus`, so a downstream client can
/// distinguish a missing capability from an unproven or budget-limited input
/// instead of collapsing every incomplete run into one generic reason.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ValueFlowIncompleteCause {
    Snapshot {
        procedure: ProcedureHandle,
        status: SemanticInputStatus,
    },
    SnapshotCoverage {
        procedure: ProcedureHandle,
    },
    /// The snapshot retained usable local relations, but one exact producer
    /// gap still blocks a complete verdict. Keeping the gap handle and its
    /// capability prevents access-path, control-flow, and other semantic
    /// blockers from being flattened into an "unknown snapshot" diagnosis.
    SemanticGap {
        gap: LogicalGapHandle,
        capability: SemanticCapability,
        status: SemanticInputStatus,
    },
    /// The snapshot's local relations are usable, but one call-target
    /// refinement gap has no complete binding in this plan. The execution
    /// layer may still close this boundary with a complete model; until then
    /// the run remains typed incomplete.
    CallResolution {
        call: CallSiteHandle,
        status: SemanticInputStatus,
    },
    CallBinding {
        call: CallSiteHandle,
        callee: ProcedureHandle,
        status: SemanticInputStatus,
    },
    CallBindingCoverage {
        call: CallSiteHandle,
        callee: ProcedureHandle,
    },
    /// A source or sink was observed in a procedure this plan mounts but the
    /// solve cannot enter (#2640).
    UnenteredProcedure {
        procedure: ProcedureHandle,
    },
    SourceEvidence {
        point: ProgramPointHandle,
    },
    SinkEvidence {
        point: ProgramPointHandle,
    },
    /// A policy-local relation was structurally bound, but its selector or
    /// port evidence was not both proven and complete.
    LocalRuleEvidence {
        point: ProgramPointHandle,
    },
}

impl ValueFlowIncompleteCause {
    pub const fn status(&self) -> Option<SemanticInputStatus> {
        match self {
            Self::Snapshot { status, .. }
            | Self::SemanticGap { status, .. }
            | Self::CallResolution { status, .. }
            | Self::CallBinding { status, .. } => Some(*status),
            Self::SnapshotCoverage { .. }
            | Self::CallBindingCoverage { .. }
            | Self::UnenteredProcedure { .. }
            | Self::SourceEvidence { .. }
            | Self::SinkEvidence { .. }
            | Self::LocalRuleEvidence { .. } => None,
        }
    }

    pub fn procedure(&self) -> &ProcedureHandle {
        match self {
            Self::Snapshot { procedure, .. }
            | Self::SnapshotCoverage { procedure }
            | Self::UnenteredProcedure { procedure } => procedure,
            Self::SemanticGap { gap, .. } => gap.procedure(),
            Self::CallResolution { call, .. } => call.procedure(),
            Self::CallBinding { callee, .. } | Self::CallBindingCoverage { callee, .. } => callee,
            Self::SourceEvidence { point }
            | Self::SinkEvidence { point }
            | Self::LocalRuleEvidence { point } => point.procedure(),
        }
    }

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Snapshot { .. } => "procedure value-flow snapshot",
            Self::SnapshotCoverage { .. } => "procedure value-flow coverage",
            Self::SemanticGap { capability, .. } => match capability {
                SemanticCapability::FieldMemory | SemanticCapability::IndexMemory => {
                    "access-path resolution"
                }
                _ => "procedure semantics",
            },
            Self::CallResolution { .. } => "call resolution",
            Self::CallBinding { .. } => "call binding",
            Self::CallBindingCoverage { .. } => "call binding coverage",
            Self::UnenteredProcedure { .. } => "procedure entry",
            Self::SourceEvidence { .. } => "source evidence",
            Self::SinkEvidence { .. } => "sink evidence",
            Self::LocalRuleEvidence { .. } => "policy-local flow-rule evidence",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct BoundValueFlowSource {
    pub id: ValueFlowSourceId,
    pub spec: ValueFlowSourceSpec,
    pub carrier: ValueFlowCarrierId,
    pub activation_triggers: Option<ValueFlowSourceListId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct BoundValueFlowSink {
    pub id: ValueFlowSinkId,
    pub spec: ValueFlowSinkSpec,
    pub carrier: ValueFlowCarrierId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CallRuleTargetKey {
    call: CallSiteHandle,
    callee: ProcedureHandle,
    kind: CallFlowRuleKind,
    target: ValueFlowCarrierId,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ObservationKey {
    point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
}

fn event_key_index<T, F>(entries: &[T], key: &ValueFlowEventKey, event_key: F) -> Option<usize>
where
    F: for<'entry> Fn(&'entry T) -> &'entry ValueFlowEventKey,
{
    entries
        .binary_search_by(|entry| event_key(entry).cmp(key))
        .ok()
}

fn indexed_entries<'a, T>(
    entries: &'a [T],
    indexes: Option<&'a [usize]>,
    feasible: bool,
) -> impl Iterator<Item = &'a T> + 'a {
    indexes
        .into_iter()
        .flatten()
        .filter(move |_| feasible)
        .map(move |index| &entries[*index])
}

fn same_propagation_configuration(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.root == right.root
        && left.guard_projection_mode == right.guard_projection_mode
        && left.contextual_bindings == right.contextual_bindings
        && left.unmodeled_call_behavior == right.unmodeled_call_behavior
        && left.external_summaries == right.external_summaries
        && left.curated_call_models == right.curated_call_models
        && left.edge_kills.len() == right.edge_kills.len()
        && left.edge_kills.iter().zip(&right.edge_kills).all(|(a, b)| {
            a.point == b.point
                && a.target == b.target
                && a.kind == b.kind
                && a.carrier == b.carrier
                && a.labels == b.labels
                && left.source_list_keys(a.sources) == right.source_list_keys(b.sources)
        })
        && left.snapshot_procedures == right.snapshot_procedures
        && left.binding_pairs == right.binding_pairs
        && left.incomplete_binding_calls == right.incomplete_binding_calls
        && left.discovery_status == right.discovery_status
        && left.discovery_complete == right.discovery_complete
        && left.structural_discovery_complete == right.structural_discovery_complete
}

/// An input that has an explicit, process-independent canonical encoding.
/// There is deliberately no blanket implementation for `Hash` or handles.
trait StableDigestInput {
    fn write_stable_input(&self, output: &mut CanonicalInput);
}

#[derive(Default, PartialEq, Eq)]
struct CanonicalInput(Vec<u8>);

struct StableBytes<'a>(&'a [u8]);

struct StableBool(bool);

struct StableU32(u32);

struct StableU64(u64);

struct StableDigestValue(StableDigest);

impl StableDigestInput for StableBytes<'_> {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        output.0.extend_from_slice(self.0);
    }
}

impl StableDigestInput for StableBool {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        output.0.push(u8::from(self.0));
    }
}

impl StableDigestInput for StableU32 {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        output.0.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl StableDigestInput for StableU64 {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        output.0.extend_from_slice(&self.0.to_le_bytes());
    }
}

impl StableDigestInput for StableDigestValue {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        output.0.extend_from_slice(self.0.as_bytes());
    }
}

impl StableDigestInput for CanonicalInput {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        output.0.extend_from_slice(&self.0);
    }
}

impl CanonicalInput {
    fn field<T: StableDigestInput>(&mut self, name: &[u8], value: &T) {
        self.len(name.len());
        self.0.extend_from_slice(name);
        let mut encoded = Self::default();
        value.write_stable_input(&mut encoded);
        self.len(encoded.0.len());
        self.0.extend_from_slice(&encoded.0);
    }

    fn len(&mut self, value: usize) {
        let value = u64::try_from(value).expect("canonical input length fits in u64");
        self.0.extend_from_slice(&value.to_le_bytes());
    }

    fn bool(&mut self, name: &[u8], value: bool) {
        self.field(name, &StableBool(value));
    }

    fn u32(&mut self, name: &[u8], value: u32) {
        self.field(name, &StableU32(value));
    }

    fn u64(&mut self, name: &[u8], value: u64) {
        self.field(name, &StableU64(value));
    }

    fn digest(&mut self, name: &[u8], value: &StableDigest) {
        self.field(name, &StableDigestValue(*value));
    }

    fn record(&mut self, name: &[u8], write: impl FnOnce(&mut Self)) {
        let mut record = Self::default();
        write(&mut record);
        self.field(name, &record);
    }

    fn sequence<T>(&mut self, name: &[u8], values: &[T], mut write: impl FnMut(&mut Self, &T)) {
        self.record(name, |record| {
            record.len(values.len());
            for value in values {
                record.record(b"item", |item| write(item, value));
            }
        });
    }

    fn sequence_canonical<T>(
        &mut self,
        name: &[u8],
        values: &[T],
        mut write: impl FnMut(&mut Self, &T),
    ) {
        let mut items = values
            .iter()
            .map(|value| {
                let mut item = Self::default();
                write(&mut item, value);
                item
            })
            .collect::<Vec<_>>();
        items.sort_unstable_by(|left, right| left.0.cmp(&right.0));
        self.record(name, |record| {
            record.len(items.len());
            for item in &items {
                record.record(b"item", |encoded| encoded.0.extend_from_slice(&item.0));
            }
        });
    }
}

/// Borrowed semantic content of an already-admitted source. This encoding is
/// not a certificate constructor and stable equality never replaces owner checks.
struct StableSelectedEntryInput<'a> {
    base: &'a ValueFlowSnapshot,
    base_status: SemanticInputStatus,
    certificate: &'a crate::analyzer::semantic::SelectedPatternEntry,
    admission_reads: brokk_bifrost_analysis::analyzer::read_ledger::ReadSetDigest,
    base_reads: brokk_bifrost_analysis::analyzer::read_ledger::ReadSetDigest,
}

impl<'a> From<&'a super::SelectedSourceEntryView> for StableSelectedEntryInput<'a> {
    fn from(entry: &'a super::SelectedSourceEntryView) -> Self {
        Self {
            base: entry.base_snapshot(),
            base_status: entry.base_status(),
            certificate: entry.stored_certificate(),
            admission_reads: entry.admission_read_digest(),
            base_reads: entry.base_read_digest(),
        }
    }
}

impl StableDigestInput for StableSelectedEntryInput<'_> {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        let Self {
            base,
            base_status,
            certificate,
            admission_reads,
            base_reads,
        } = self;
        write_procedure_handle(output, b"base_procedure", base.procedure());
        write_oracle_call_context(output, b"base_context", base.context());
        write_semantic_input_status(output, b"base_status", *base_status);
        output.u32(b"candidate", certificate.candidate_ordinal());
        output.u32(b"gap", certificate.gap().get());
        output.record(b"field", |record| {
            for (name, position) in [
                (b"start".as_slice(), certificate.field().start()),
                (b"end".as_slice(), certificate.field().end()),
            ] {
                record.record(name, |record| {
                    record.u32(b"byte", position.byte_offset());
                    record.u32(b"line", position.line());
                    record.u32(b"column", position.byte_column());
                });
            }
        });
        let observation = certificate.observation();
        write_procedure_handle(output, b"value_procedure", observation.value().procedure());
        output.u32(b"value", observation.value().id().get());
        write_program_point_handle(output, b"point", observation.point());
        output.field(
            b"phase",
            &StableBytes(match observation.phase() {
                crate::analyzer::semantic::ObservationPhase::BeforeEffects => b"before_effects",
                crate::analyzer::semantic::ObservationPhase::AfterEffects => b"after_effects",
            }),
        );
        write_oracle_call_context(output, b"context", observation.context());
        output.field(b"admission_reads", &StableBytes(admission_reads.as_bytes()));
        output.field(b"base_reads", &StableBytes(base_reads.as_bytes()));
    }
}

struct StablePropagationInput<'a>(&'a ValueFlowPlan);

impl StableDigestInput for StablePropagationInput<'_> {
    fn write_stable_input(&self, output: &mut CanonicalInput) {
        // This is the one propagation field inventory. Keep this destructure
        // exhaustive: every newly added ValueFlowPlan field must be included
        // below or explicitly excluded here with its semantic reason.
        let ValueFlowPlan {
            guard_projection_mode,
            root,
            unmodeled_call_behavior,
            external_summaries,
            endpoint_projections: _, // Derived from external_summaries, whose canonical set is hashed below.
            curated_call_models,
            carriers: _, // Dense plan storage; referenced propagation carriers are encoded by stable keys.
            carrier_keys, // Dense lookup; emitted only through the stable keys referenced by rules.
            carrier_ids: _,
            interference_shared_carriers: _, // Derived from frozen carrier/procedure inputs.
            local_rules,
            local_rule_point_index: _, // Derived lookup index.
            call_rules,
            contextual_bindings,
            call_rule_reverse_index: _, // Derived lookup index.
            fallback_profiles: _,       // Not part of the exact propagation compatibility relation.
            fallback_locations: _,      // Derived fallback lookup state.
            summary_location_bindings,
            sources,
            source_key_order, // Stable-key index; semantic source records are emitted canonically below.
            source_index: _,  // Derived observation lookup index.
            sinks: _,         // Ordinary sink observations are demand, not transfer semantics.
            sink_index: _,    // Derived observation lookup index.
            source_lists: _, // The referenced event keys, not list allocation IDs, are semantic inputs.
            edge_kills,
            edge_kill_index: _, // Derived edge-kill lookup index.
            snapshot_procedures,
            infeasible_points: _, // Derived from the same frozen procedure rows.
            binding_pairs,
            call_binding_index: _, // Derived from the encoded pairs and incomplete ledger.
            resolved_external_calls,
            collection_cell_calls,
            payload_calls,
            payload_projections,
            discovery_status,
            first_incomplete_cause: _, // Diagnostic provenance, excluded by compatibility equality.
            incomplete_causes: _,      // Run diagnostic provenance, not propagation semantics.
            snapshot_discoveries, // M1 exact per-snapshot domain quality, paired with its procedure below.
            snapshot_completeness: _, // Derived AND-fold of the encoded snapshot domain.
            snapshot_selection_domains,
            non_snapshot_discovery_complete: _, // Not compared by propagation compatibility.
            endpoint_discovery_complete: _, // Endpoint-only quality, combined across union members.
            incomplete_binding_calls,       // Propagation input: controls global call passthrough.
            ambiguous_dispatch: _, // Endpoint-dispatch quality, combined across union members.
            discovery_complete,
            structural_discovery_complete,
            owner: _, // Retention ownership is process-local and not semantic identity.
        } = self.0;
        if *guard_projection_mode != Default::default() {
            output.0.extend_from_slice(b"policy-proved-guards-only\0");
        }

        write_procedure_handle(output, b"root", root);
        output.field(
            b"unmodeled_call_behavior",
            &StableBytes(unmodeled_call_behavior.label().as_bytes()),
        );
        write_external_summary_set(output, external_summaries);
        output.sequence_canonical(
            b"curated_call_models",
            curated_call_models,
            |record, model| {
                write_call_site_handle(record, b"call", &model.call);
                record.field(b"model", &StableBytes(model.model.fingerprint().as_bytes()));
            },
        );

        output.sequence_canonical(b"local_rules", local_rules, |record, rule| {
            write_program_point_handle(record, b"point", &rule.point);
            record.u32(b"event_index", rule.event_index);
            record.field(b"kind", &StableBytes(relation_kind_label(rule.kind)));
            write_value_transfer(record, b"transfer", rule.transfer);
            record.digest(
                b"source",
                &stable_carrier_digest(&carrier_keys[rule.source.index()]),
            );
            record.digest(
                b"target",
                &stable_carrier_digest(&carrier_keys[rule.target.index()]),
            );
            write_proof_status(record, b"proof", &rule.proof);
            write_evidence_completeness(record, b"completeness", &rule.completeness);
            record.bool(b"policy_local", rule.policy_local);
            record.bool(b"strong_update", rule.strong_update);
            record.bool(b"direct_cell_overwrite", rule.direct_cell_overwrite);
            record.bool(
                b"joins_same_event_alternative",
                rule.joins_same_event_alternative,
            );
        });

        output.bool(b"contextual_bindings", *contextual_bindings);
        output.sequence_canonical(b"call_rules", call_rules, |record, rule| {
            write_oracle_call_context(record, b"context", &rule.context);
            write_call_site_handle(record, b"call", &rule.call);
            write_procedure_handle(record, b"callee", &rule.callee);
            record.field(b"kind", &StableBytes(call_flow_rule_label(rule.kind)));
            write_value_transfer(record, b"transfer", rule.transfer);
            record.digest(
                b"source",
                &stable_carrier_digest(&carrier_keys[rule.source.index()]),
            );
            record.digest(
                b"target",
                &stable_carrier_digest(&carrier_keys[rule.target.index()]),
            );
            write_proof_status(record, b"proof", &rule.proof);
            write_evidence_completeness(record, b"completeness", &rule.completeness);
        });
        output.sequence_canonical(
            b"summary_location_bindings",
            summary_location_bindings,
            |record, binding| {
                write_call_site_handle(record, b"call", &binding.call);
                write_summary_port(record, b"port", &binding.port);
                match binding.carrier {
                    Some(carrier) => record.digest(
                        b"carrier",
                        &stable_carrier_digest(&carrier_keys[carrier.index()]),
                    ),
                    None => record.field(b"carrier", &StableBytes(b"none")),
                }
            },
        );
        let semantic_sources = source_key_order
            .iter()
            .map(|id| &sources[id.index()])
            .filter(|source| {
                source.spec.activation_triggers().is_some()
                    || source.spec.selected_entry().is_some()
            })
            .collect::<Vec<_>>();
        output.sequence_canonical(b"semantic_sources", &semantic_sources, |record, source| {
            record.digest(b"key", &stable_event_digest(source.spec.key()));
            write_program_point_handle(record, b"point", source.spec.point());
            record.field(b"phase", &StableBytes(phase_label(source.spec.phase())));
            record.digest(
                b"carrier",
                &stable_carrier_digest(&carrier_keys[source.carrier.index()]),
            );
            let spec_carrier = source
                .spec
                .carrier()
                .stable_key()
                .expect("validated semantic source has a stable carrier key");
            record.digest(b"spec_carrier", &stable_carrier_digest(&spec_carrier));
            write_proof_status(record, b"proof", source.spec.proof());
            write_evidence_completeness(record, b"completeness", source.spec.completeness());
            write_call_site_handles(
                record,
                b"dispatch_obligations",
                source.spec.dispatch_obligations(),
            );
            let triggers = source
                .spec
                .activation_triggers()
                .map(|list| {
                    self.0
                        .source_list_keys(list)
                        .into_iter()
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            record.sequence_canonical(b"activation_triggers", &triggers, |item, key| {
                item.digest(b"event", &stable_event_digest(key));
            });
            match source.spec.selected_entry() {
                Some(entry) => record.record(b"selected_entry", |record| {
                    record.bool(b"present", true);
                    record.field(b"content", &StableSelectedEntryInput::from(entry.as_ref()));
                }),
                None => record.record(b"selected_entry", |record| record.bool(b"present", false)),
            }
        });

        output.sequence_canonical(b"edge_kills", edge_kills, |record, kill| {
            write_program_point_handle(record, b"point", &kill.point);
            record.u32(b"target", kill.target.get());
            record.field(b"kind", &StableBytes(kill.kind.label().as_bytes()));
            let key = kill
                .carrier
                .stable_key()
                .expect("a validated edge-kill carrier has a stable key");
            record.digest(b"carrier", &stable_carrier_digest(&key));
            write_taint_class_set(record, b"labels", kill.labels.as_ref());
            let sources = self
                .0
                .source_list_keys(kill.sources)
                .into_iter()
                .cloned()
                .collect::<Vec<_>>();
            record.sequence_canonical(b"sources", &sources, |item, key| {
                item.digest(b"event", &stable_event_digest(key));
            });
        });
        assert_eq!(
            snapshot_procedures.len(),
            snapshot_selection_domains.len(),
            "snapshot domain alignment"
        );
        assert_eq!(
            snapshot_procedures.len(),
            snapshot_discoveries.len(),
            "snapshot quality alignment"
        );
        let snapshot_domains = snapshot_procedures
            .iter()
            .zip(snapshot_selection_domains.iter())
            .zip(snapshot_discoveries.iter())
            .collect::<Vec<_>>();
        output.sequence_canonical(
            b"snapshot_domains",
            &snapshot_domains,
            |record, ((procedure, (context, gap)), discovery)| {
                write_procedure_handle(record, b"procedure", procedure);
                write_oracle_call_context(record, b"context", context);
                record.record(b"selected_gap", |record| match gap {
                    Some(gap) => {
                        record.bool(b"present", true);
                        record.u32(b"id", gap.get());
                    }
                    None => record.bool(b"present", false),
                });
                match discovery {
                    SnapshotDiscovery::Complete => {
                        record.field(b"classification", &StableBytes(b"complete"))
                    }
                    SnapshotDiscovery::Refinable { calls } => {
                        record.record(b"classification", |record| {
                            record.field(b"kind", &StableBytes(b"refinable"));
                            write_call_site_handles(record, b"calls", calls);
                        })
                    }
                    SnapshotDiscovery::Incomplete { gap } => {
                        record.record(b"classification", |record| {
                            record.field(b"kind", &StableBytes(b"incomplete"));
                            match gap {
                                Some((gap, capability)) => {
                                    record.bool(b"gap_present", true);
                                    write_procedure_handle(
                                        record,
                                        b"gap_procedure",
                                        gap.procedure(),
                                    );
                                    match gap.id() {
                                        crate::analyzer::semantic::GapKey::Gap(id) => {
                                            record.field(b"gap_kind", &StableBytes(b"gap"));
                                            record.u32(b"gap_id", id.get());
                                        }
                                        crate::analyzer::semantic::GapKey::Member(member) => {
                                            record.field(b"gap_kind", &StableBytes(b"member"));
                                            record.u32(b"gap_id", member.base_gap_id.get());
                                            record.u32(b"gap_owner", member.owner.get());
                                        }
                                    }
                                    record.field(
                                        b"capability",
                                        &StableBytes(capability.label().as_bytes()),
                                    );
                                }
                                None => record.bool(b"gap_present", false),
                            }
                        })
                    }
                }
            },
        );
        output.sequence_canonical(b"binding_pairs", binding_pairs, |record, (call, callee)| {
            write_call_site_handle(record, b"call", call);
            write_procedure_handle(record, b"callee", callee);
        });
        output.sequence_canonical(
            b"resolved_external_calls",
            resolved_external_calls,
            |record, call| {
                write_call_site_handle(record, b"call", call);
            },
        );
        output.sequence_canonical(
            b"collection_cell_calls",
            collection_cell_calls,
            |record, call| {
                write_call_site_handle(record, b"call", call);
            },
        );
        {
            output.sequence_canonical(b"payload_calls", payload_calls, |record, (call, path)| {
                write_call_site_handle(record, b"call", call);
                write_summary_port(
                    record,
                    b"output",
                    &SummaryPort::NormalReturn.projected(Some(path)),
                );
            });
            output.sequence_canonical(
                b"payload_projections",
                payload_projections,
                |record, (procedure, identity)| {
                    write_procedure_handle(record, b"procedure", procedure);
                    record.digest(b"projection", identity);
                },
            );
        }
        // Omit the optional field for empty ledgers to preserve their prior
        // stable propagation bytes. Context call sequences remain ordered.
        if !incomplete_binding_calls.is_empty() {
            output.sequence_canonical(
                b"incomplete_binding_calls",
                incomplete_binding_calls,
                |record, call| write_call_site_handle(record, b"call", call),
            );
        }
        write_semantic_input_status(output, b"discovery_status", *discovery_status);
        output.bool(b"discovery_complete", *discovery_complete);
        output.bool(
            b"structural_discovery_complete",
            *structural_discovery_complete,
        );
    }
}

fn stable_digest(domain: &[u8], write: impl FnOnce(&mut LengthDelimitedDigest)) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(domain);
    write(&mut digest);
    digest.finish()
}

fn stable_locator_digest(locator: &SemanticLocator) -> StableDigest {
    stable_digest(b"bifrost.value-flow.semantic-locator-input.v1", |digest| {
        locator.push_stable_identity(digest);
    })
}

fn stable_carrier_digest(carrier: &ValueFlowCarrierKey) -> StableDigest {
    stable_digest(b"bifrost.value-flow.carrier-input.v1", |digest| {
        carrier.push_stable_identity(digest);
    })
}

fn stable_event_digest(event: &ValueFlowEventKey) -> StableDigest {
    stable_digest(b"bifrost.value-flow.event-input.v1", |digest| {
        event.push_stable_identity(digest);
    })
}

fn stable_procedure_digest(procedure: &ProcedureHandle) -> StableDigest {
    stable_digest(b"bifrost.value-flow.procedure-input.v1", |digest| {
        digest.push(procedure.artifact().key().fingerprint().as_bytes());
        digest.push(procedure.artifact().materialization_id().as_bytes());
        digest.push(&procedure.id().get().to_le_bytes());
        digest.push(match procedure.interpretation() {
            crate::analyzer::semantic::ProcedureInterpretation::Base => b"base",
            crate::analyzer::semantic::ProcedureInterpretation::CandidateAlternate => {
                b"candidate_alternate"
            }
            crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
                b"executable_alternate"
            }
        });
        digest.push(stable_locator_digest(procedure.semantics().locator()).as_bytes());
        match procedure.interpretation() {
            crate::analyzer::semantic::ProcedureInterpretation::Base => {
                digest.push(b"base_materialization");
            }
            crate::analyzer::semantic::ProcedureInterpretation::CandidateAlternate => {
                let alternate = procedure
                    .artifact()
                    .procedure(procedure.id())
                    .and_then(|base| {
                        base.candidate_macro_alternate_materialization_id()
                            .or_else(|| {
                                base.lexical_ownership_alternate()
                                    .map(|alternate| alternate.parts_materialization_id())
                            })
                    })
                    .expect("a candidate-alternate handle has alternate materialization content");
                digest.push(b"alternate_materialization");
                digest.push(alternate.as_bytes());
            }
            crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
                digest.push(b"executable_materialization");
                digest.push(procedure.semantics().parts_materialization_id().as_bytes());
            }
        }
    })
}

fn stable_point_digest(point: &ProgramPointHandle) -> StableDigest {
    stable_digest(b"bifrost.value-flow.program-point-input.v1", |digest| {
        digest.push(stable_procedure_digest(point.procedure()).as_bytes());
        digest.push(&point.id().get().to_le_bytes());
    })
}

fn stable_call_site_digest(call: &CallSiteHandle) -> StableDigest {
    stable_digest(b"bifrost.value-flow.call-site-input.v1", |digest| {
        digest.push(stable_procedure_digest(call.procedure()).as_bytes());
        digest.push(&call.id().get().to_le_bytes());
    })
}

fn write_procedure_handle(output: &mut CanonicalInput, name: &[u8], value: &ProcedureHandle) {
    output.digest(name, &stable_procedure_digest(value));
}

fn write_external_summary_set(output: &mut CanonicalInput, value: &ExternalSemanticSummarySet) {
    output.record(b"external_summaries", |record| {
        record.field(b"fingerprint", &StableBytes(value.fingerprint().as_bytes()));
        match value.compatibility() {
            Some(compatibility) => {
                record.record(b"compatibility", |compatibility_record| {
                    compatibility_record.u32(b"schema", compatibility.schema().get());
                    compatibility_record.digest(b"semantics", &compatibility.semantics().digest());
                    compatibility_record.digest(b"context", &compatibility.context().digest());
                    compatibility_record.digest(b"behavior", &compatibility.behavior().digest());
                    compatibility_record.field(
                        b"behavior_read",
                        &StableBytes(compatibility.behavior().read_bytes()),
                    );
                    compatibility_record
                        .digest(b"dependencies", &compatibility.dependencies().digest());
                    compatibility_record.field(
                        b"unmodeled_call_behavior",
                        &StableBytes(compatibility.unmodeled_call_behavior().label().as_bytes()),
                    );
                });
            }
            None => record.field(b"compatibility", &StableBytes(b"none")),
        }
    });
}

fn write_program_point_handle(
    output: &mut CanonicalInput,
    name: &[u8],
    value: &ProgramPointHandle,
) {
    output.digest(name, &stable_point_digest(value));
}

fn write_call_site_handle(output: &mut CanonicalInput, name: &[u8], value: &CallSiteHandle) {
    output.digest(name, &stable_call_site_digest(value));
}

fn write_call_site_handles(output: &mut CanonicalInput, name: &[u8], values: &[CallSiteHandle]) {
    output.sequence(name, values, |record, call| {
        write_call_site_handle(record, b"call", call);
    });
}

fn write_oracle_call_context(output: &mut CanonicalInput, name: &[u8], value: &OracleCallContext) {
    output.record(name, |record| {
        write_call_site_handles(record, b"calls", value.calls());
        record.bool(b"truncated", value.was_truncated());
    });
}

fn write_proof_status(output: &mut CanonicalInput, name: &[u8], value: &ProofStatus) {
    output.digest(
        name,
        &stable_digest(b"bifrost.value-flow.proof-status.v1", |digest| {
            push_proof_status(digest, value);
        }),
    );
}

fn write_evidence_completeness(
    output: &mut CanonicalInput,
    name: &[u8],
    value: &EvidenceCompleteness,
) {
    output.digest(
        name,
        &stable_digest(b"bifrost.value-flow.evidence-completeness.v1", |digest| {
            push_evidence_completeness(digest, value);
        }),
    );
}

fn write_value_transfer(output: &mut CanonicalInput, name: &[u8], value: Option<ValueTransfer>) {
    output.digest(
        name,
        &stable_digest(b"bifrost.value-flow.transfer.v1", |digest| {
            push_value_transfer(digest, value);
        }),
    );
}

fn write_summary_port(output: &mut CanonicalInput, name: &[u8], value: &SummaryPort) {
    output.digest(
        name,
        &stable_digest(b"bifrost.value-flow.summary-port.v1", |digest| {
            push_summary_port(digest, value);
        }),
    );
}

fn write_taint_class_set(output: &mut CanonicalInput, name: &[u8], value: Option<&TaintClassSet>) {
    let identity = value.map(|labels| {
        stable_digest(b"bifrost.value-flow.taint-class-set.v1", |digest| {
            push_edge_kill_labels(digest, Some(labels));
        })
    });
    match identity {
        Some(digest) => output.digest(name, &digest),
        None => output.field(name, &StableBytes(b"none")),
    }
}

fn write_semantic_input_status(
    output: &mut CanonicalInput,
    name: &[u8],
    value: SemanticInputStatus,
) {
    output.record(name, |record| {
        record.field(b"label", &StableBytes(value.label().as_bytes()));
        if let Some(capability) = value.unsupported_capability() {
            record.field(b"capability", &StableBytes(capability.label().as_bytes()));
        }
        if let Some(exceeded) = value.budget_exceeded() {
            // Preserve every field of the recorded exceedance quality.
            record.record(b"exceeded", |record| {
                record.field(
                    b"dimension",
                    &StableBytes(exceeded.dimension().label().as_bytes()),
                );
                record.u64(
                    b"limit",
                    u64::try_from(exceeded.limit()).expect("recorded limit fits in u64"),
                );
                record.u64(
                    b"attempted",
                    u64::try_from(exceeded.attempted()).expect("recorded work fits in u64"),
                );
            });
        }
    });
}

fn call_flow_rule_label(kind: CallFlowRuleKind) -> &'static [u8] {
    match kind {
        CallFlowRuleKind::Call => b"call",
        CallFlowRuleKind::NormalReturn => b"normal_return",
        CallFlowRuleKind::ExceptionalReturn => b"exceptional_return",
    }
}

fn phase_label(phase: ValueFlowObservationPhase) -> &'static [u8] {
    match phase {
        ValueFlowObservationPhase::BeforeEffects => b"before_effects",
        ValueFlowObservationPhase::AfterEffects => b"after_effects",
    }
}

/// Immutable point lookup tables derived from the canonical local rule array.
/// The values are rule-array positions in canonical forward order rather than
/// cloned rules, so every lookup retains the plan's one authoritative rule
/// representation; the backward accessor reverses a bucket only while reading.
#[derive(Debug, Clone, Default)]
struct LocalRulePointIndex {
    /// Every local rule at a point. A backward preimage may change carriers,
    /// so a target-only bucket is insufficient for chained same-point rules.
    by_point: HashMap<ProgramPointHandle, Box<[usize]>>,
}

/// Immutable reverse lookup tables derived from the canonical call rule array.
/// Entries for one target retain the canonical source ordering used by the
/// forward client.
#[derive(Debug, Clone, Default)]
struct CallRuleReverseIndex {
    by_target: HashMap<CallRuleTargetKey, Box<[usize]>>,
}

/// Immutable point/phase lookup table for one observation kind.
#[derive(Debug, Clone, Default)]
struct ObservationIndex {
    by_point_phase: HashMap<ObservationKey, Box<[usize]>>,
}

impl LocalRulePointIndex {
    fn retained_heap_bytes(&self) -> usize {
        reverse_index_heap_bytes(&self.by_point)
    }
}

impl CallRuleReverseIndex {
    fn retained_heap_bytes(&self) -> usize {
        reverse_index_heap_bytes(&self.by_target)
    }
}

impl ObservationIndex {
    fn retained_heap_bytes(&self) -> usize {
        reverse_index_heap_bytes(&self.by_point_phase)
    }
}

impl EdgeKillIndex {
    fn retained_heap_bytes(&self) -> usize {
        self.by_edge
            .capacity()
            .saturating_mul(
                std::mem::size_of::<(EdgeKillKey, Box<[BoundValueFlowEdgeKill]>)>()
                    .saturating_add(1),
            )
            .saturating_add(
                self.by_edge
                    .values()
                    .map(|kills| {
                        kills
                            .iter()
                            .fold(size_of_val(kills.as_ref()), |total, kill| {
                                total.saturating_add(
                                    kill.labels
                                        .as_ref()
                                        .map_or(0, TaintClassSet::retained_heap_bytes),
                                )
                            })
                    })
                    .fold(0usize, usize::saturating_add),
            )
    }
}

fn reverse_index_heap_bytes<K>(index: &HashMap<K, Box<[usize]>>) -> usize {
    index
        .capacity()
        .saturating_mul(std::mem::size_of::<(K, Box<[usize]>)>().saturating_add(1))
        .saturating_add(
            index
                .values()
                .map(|positions| size_of_val(positions.as_ref()))
                .fold(0usize, usize::saturating_add),
        )
}

/// Precompute only for procedures with interference, once per plan operation.
/// One ownership derivation serves every location of the same procedure.
fn interference_shared_carriers(carriers: &[ValueFlowCarrier]) -> Box<[bool]> {
    let mut ownership = HashMap::default();
    carriers
        .iter()
        .map(|carrier| {
            let ValueFlowCarrier::Location(location) = carrier else {
                return false;
            };
            let Some(procedure) = carrier.procedure() else {
                return true;
            };
            let (affected, facts) = ownership.entry(procedure).or_insert_with(|| {
                let affected = procedure.semantics().points().iter().any(|point| {
                    point
                        .events
                        .iter()
                        .any(|event| event.effect == SemanticEffect::MemoryInterference)
                });
                (
                    affected,
                    crate::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(
                        procedure,
                    ),
                )
            });
            *affected && facts.may_modify(location)
        })
        .collect()
}

/// Immutable, canonical, already-resolved transfer plan for one solver run.
#[derive(Debug, Clone)]
pub struct ValueFlowPlan {
    guard_projection_mode: crate::analyzer::semantic::partial_flow::GuardProjectionMode,
    root: ProcedureHandle,
    unmodeled_call_behavior: UnmodeledCallBehavior,
    external_summaries: ExternalSemanticSummarySet,
    // Derived from external_summaries; avoids rescanning every model at each
    // source introduction. Canonical identities already include the set.
    endpoint_projections: bool,
    curated_call_models: Box<[ValueFlowCuratedCallModel]>,
    carriers: Box<[ValueFlowCarrier]>,
    carrier_keys: Box<[ValueFlowCarrierKey]>,
    /// Derived from the same frozen carriers and procedures, charged by retained_bytes.
    interference_shared_carriers: Box<[bool]>,
    carrier_ids: HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
    local_rules: Box<[LocalFlowRule]>,
    /// Derived lookup only; canonical rule identity remains `local_rules`.
    /// This field is intentionally absent from `PartialEq`, `Hash`, and
    /// propagation compatibility; `retained_bytes` still charges its storage.
    local_rule_point_index: LocalRulePointIndex,
    call_rules: Box<[CallFlowRule]>,
    contextual_bindings: bool,
    /// Derived lookup only; canonical rule identity remains `call_rules`.
    /// This field is intentionally absent from `PartialEq`, `Hash`, and
    /// propagation compatibility; `retained_bytes` still charges its storage.
    call_rule_reverse_index: CallRuleReverseIndex,
    fallback_profiles: Box<[CallFallbackProfile]>,
    fallback_locations: FallbackLocationIndex,
    summary_location_bindings: Box<[BoundSummaryLocationBinding]>,
    sources: Box<[BoundValueFlowSource]>,
    /// Canonical event-key order for external identity lookup; IDs remain insertion-local.
    source_key_order: Box<[ValueFlowSourceId]>,
    /// Derived point/phase lookup; observation identity remains `sources`.
    source_index: ObservationIndex,
    sinks: Box<[BoundValueFlowSink]>,
    /// Derived point/phase lookup; observation identity remains `sinks`.
    sink_index: ObservationIndex,
    source_lists: Box<[Box<[ValueFlowSourceId]>]>,
    edge_kills: Box<[ValueFlowEdgeKillSpec]>,
    /// Derived dense-ID lookup; canonical identity remains `edge_kills`.
    edge_kill_index: EdgeKillIndex,
    snapshot_procedures: Box<[ProcedureHandle]>,
    /// Derived from the same procedures the plan was built over, so it is
    /// deliberately absent from `PartialEq` and `Hash`: two plans that agree on
    /// their inputs cannot disagree here (#2443 slice 2).
    infeasible_points: ConstantInfeasiblePoints,
    binding_pairs: Box<[(CallSiteHandle, ProcedureHandle)]>,
    /// Functional ordered lookup over binding_pairs and incomplete_binding_calls.
    /// Rebuild when either authoritative input changes; not independent identity.
    call_binding_index: CallBindingIndex,
    resolved_external_calls: Box<[CallSiteHandle]>,
    /// Calls whose snapshot bound a collection contract to container cells
    /// (#10989); their summaries' receiver transfers do not apply at the
    /// normal continuation.
    collection_cell_calls: Box<[CallSiteHandle]>,
    payload_calls: Box<
        [(
            CallSiteHandle,
            crate::analyzer::semantic_model::SummaryEndpointPath,
        )],
    >,
    payload_projections: Box<[(ProcedureHandle, StableDigest)]>,
    discovery_status: SemanticInputStatus,
    first_incomplete_cause: Option<ValueFlowIncompleteCause>,
    /// Run-level diagnostic provenance; never attributed to individual findings.
    incomplete_causes: Box<[ValueFlowIncompleteCause]>,
    snapshot_discoveries: Box<[SnapshotDiscovery]>,
    /// Derived AND-fold of the aligned snapshot procedures/discoveries; no
    /// independent identity input. Rebuild whenever that authoritative domain
    /// changes. Retained census includes the table and owned durable-key data.
    snapshot_completeness: SnapshotCompletenessIndex,
    /// Semantic snapshot domain, aligned with snapshot_procedures and
    /// snapshot_discoveries, taken from actual inputs rather than source proofs.
    /// The canonical propagation stream encodes aligned semantic records;
    /// batching independently compares exact query-local owners. Neither owner
    /// pointers nor source proof allocation addresses enter stable identity.
    snapshot_selection_domains: Box<[(OracleCallContext, Option<SemanticGapId>)]>,
    non_snapshot_discovery_complete: bool,
    /// Endpoint-only slice of `non_snapshot_discovery_complete`: whether every
    /// source and sink spec is proven, complete, and entered. Binding-input
    /// incompleteness is tracked per call in `incomplete_binding_calls` so a
    /// curated model that claims a call's whole behavior can answer it at
    /// result time.
    endpoint_discovery_complete: bool,
    /// Calls whose `CallBindings` input stayed incomplete. Discovery closes
    /// only when each is answered by a curated model over a fully modeled
    /// result boundary; without a curated model the plan stays exactly as
    /// strict as the combined flag was. Canonical propagation input: these
    /// calls also retain global passthrough instead of replacing it.
    incomplete_binding_calls: Box<[CallSiteHandle]>,
    ambiguous_dispatch: bool,
    discovery_complete: bool,
    structural_discovery_complete: bool,
    owner: Arc<()>,
}

/// A plan feature whose ICFG semantics the unit-label composition client
/// cannot yet reproduce. Selection records this reason and uses ICFG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueFlowCompositionExclusion {
    MissingEndpoint,
    ConditionalSource,
    EndpointDispatchObligation,
    CuratedModel,
    ExternalSummary,
    SummaryLocation,
    EdgeKill,
    LocationCarrier,
    AuthoredLocalRule,
    ReturnedCallableCapture,
}

fn same_plan_structure(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    same_propagation_configuration(left, right)
        && left.carriers == right.carriers
        && left.carrier_keys == right.carrier_keys
        && left.carrier_ids == right.carrier_ids
        && left.local_rules == right.local_rules
        && left.call_rules == right.call_rules
        && left.fallback_profiles == right.fallback_profiles
        && left.fallback_locations == right.fallback_locations
        && left.summary_location_bindings == right.summary_location_bindings
        && left.sinks == right.sinks
        && left.resolved_external_calls == right.resolved_external_calls
        && left.collection_cell_calls == right.collection_cell_calls
        && left.payload_calls == right.payload_calls
        && left.payload_projections == right.payload_projections
        && left.first_incomplete_cause == right.first_incomplete_cause
        && left.incomplete_causes == right.incomplete_causes
        && left.snapshot_discoveries == right.snapshot_discoveries
        && left.snapshot_selection_domains == right.snapshot_selection_domains
        && left.non_snapshot_discovery_complete == right.non_snapshot_discovery_complete
        && left.ambiguous_dispatch == right.ambiguous_dispatch
}

impl PartialEq for ValueFlowPlan {
    fn eq(&self, other: &Self) -> bool {
        same_plan_structure(self, other) && same_source_specs(self, other)
    }
}

impl Eq for ValueFlowPlan {}

impl Hash for ValueFlowPlan {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.root.hash(state);
        if self.guard_projection_mode != Default::default() {
            "policy-proved-guards-only".hash(state);
        }
        self.unmodeled_call_behavior.hash(state);
        self.external_summaries.fingerprint().hash(state);
        self.curated_call_models.len().hash(state);
        for model in &self.curated_call_models {
            model.call.hash(state);
            model.model.fingerprint().hash(state);
        }
        self.carrier_keys.hash(state);
        self.local_rules.hash(state);
        self.contextual_bindings.hash(state);
        self.call_rules.hash(state);
        self.fallback_profiles.hash(state);
        self.summary_location_bindings.hash(state);
        let sources = self
            .source_key_order
            .iter()
            .map(|id| &self.sources[id.index()])
            .collect::<Vec<_>>();
        // Keep SourceId as the element type: registration digests also encode
        // Hasher write boundaries, which primitive slice hashing can combine.
        let mut ranks = vec![ValueFlowSourceId::new(0); self.sources.len()];
        for (rank, source) in sources.iter().enumerate() {
            ranks[source.id.index()] =
                ValueFlowSourceId::try_from_index(rank).expect("a validated source rank fits u32");
        }
        sources.len().hash(state);
        for source in sources {
            ranks[source.id.index()].hash(state);
            hash_source_spec(self, &source.spec, state);
            source.carrier.hash(state);
            source
                .activation_triggers
                .map(|list| {
                    let mut ids = self
                        .source_list(list)
                        .iter()
                        .map(|id| ranks[id.index()])
                        .collect::<Vec<_>>();
                    ids.sort_unstable();
                    ids
                })
                .hash(state);
        }
        self.sinks.hash(state);
        self.edge_kills.len().hash(state);
        for kill in &self.edge_kills {
            kill.point.hash(state);
            kill.target.hash(state);
            kill.kind.hash(state);
            kill.carrier.hash(state);
            self.source_list_keys(kill.sources).hash(state);
            if let Some(labels) = &kill.labels {
                b"edge_kill_labels".hash(state);
                labels.hash(state);
            }
        }
        self.snapshot_procedures.hash(state);
        self.binding_pairs.hash(state);
        self.resolved_external_calls.hash(state);
        self.collection_cell_calls.hash(state);
        if !self.payload_projections.is_empty() {
            b"selected-payload-projection".hash(state);
            self.payload_calls.hash(state);
            self.payload_projections.hash(state);
        }
        self.discovery_status.hash(state);
        self.first_incomplete_cause.hash(state);
        self.incomplete_causes.hash(state);
        self.snapshot_discoveries.hash(state);
        self.non_snapshot_discovery_complete.hash(state);
        self.ambiguous_dispatch.hash(state);
        self.discovery_complete.hash(state);
        self.structural_discovery_complete.hash(state);
        if !self.incomplete_binding_calls.is_empty() {
            b"incomplete_binding_calls".hash(state);
            self.incomplete_binding_calls.hash(state);
        }
    }
}

/// The program points a constant branch condition proves cannot execute, for
/// every procedure in one plan that has any (#2443 slice 2).
///
/// Almost always empty, and the empty case costs one length check: a lowerer
/// that folds `if (false)` emits no excluded edge at all -- the guard row
/// records the fold, and the dead region is unreachable without help from
/// here. What this covers is a condition a lowerer normalizes but does not
/// fold, such as Java's `!true`, where both arms are real edges and the solver
/// would otherwise walk the one that cannot execute.
///
/// A procedure with any infeasible point keeps its points sorted, so a lookup
/// is a scan of a list that is normally length zero followed by a binary
/// search.
type ConstantInfeasiblePoints = Box<[(ProcedureHandle, Box<[ProgramPointId]>)]>;

fn constant_infeasible_points<'a>(
    procedures: impl IntoIterator<Item = &'a ProcedureHandle>,
) -> ConstantInfeasiblePoints {
    let mut index: Vec<(ProcedureHandle, Box<[ProgramPointId]>)> = Vec::new();
    for procedure in procedures {
        if index.iter().any(|(known, _)| known == procedure) {
            continue;
        }
        let points = procedure_infeasible_points(procedure.semantics());
        if !points.is_empty() {
            index.push((procedure.clone(), points));
        }
    }
    index.into_boxed_slice()
}

// Checkout-independent renderings of the handles and keys a public plan
// identity names. `durable_key()` and the derived `Debug` of a locator carry
// the absolute workspace mount, so two identical workspaces at different roots
// would otherwise publish different endpoint IDs (#9127).
fn public_local_key<I: Copy>(
    handle: &crate::analyzer::semantic::ProcedureLocalHandle<I>,
) -> (StableDigest, I) {
    (procedure_public_digest(handle.procedure()), handle.id())
}

fn public_event_key(key: &ValueFlowEventKey) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(b"bifrost.value_flow.public_event.v1");
    key.push_stable_identity(&mut digest);
    digest.finish()
}

fn public_snapshot_discovery(discovery: &SnapshotDiscovery) -> String {
    match discovery {
        SnapshotDiscovery::Complete => "complete".to_owned(),
        SnapshotDiscovery::Refinable { calls } => format!(
            "refinable {:?}",
            calls.iter().map(public_local_key).collect::<Vec<_>>()
        ),
        SnapshotDiscovery::Incomplete { gap } => format!(
            "incomplete {:?}",
            gap.as_ref()
                .map(|(gap, capability)| (public_local_key(gap), capability))
        ),
    }
}

// Use the existing checkout-independent full-cause encoding as one stable sort
// key. Deduplication uses typed handle/status identity, never rendered messages.
fn canonical_incomplete_causes(
    mut causes: Vec<ValueFlowIncompleteCause>,
) -> Box<[ValueFlowIncompleteCause]> {
    let mut seen = HashSet::default();
    causes.retain(|cause| seen.insert(cause.clone()));
    causes.sort_by_cached_key(public_incomplete_cause);
    causes.into_boxed_slice()
}

fn public_incomplete_cause(cause: &ValueFlowIncompleteCause) -> String {
    use ValueFlowIncompleteCause as Cause;
    match cause {
        Cause::Snapshot { procedure, status } => {
            format!(
                "snapshot {:?}",
                (procedure_public_digest(procedure), status)
            )
        }
        Cause::SnapshotCoverage { procedure } => {
            format!("snapshot_coverage {:?}", procedure_public_digest(procedure))
        }
        Cause::SemanticGap {
            gap,
            capability,
            status,
        } => format!(
            "semantic_gap {:?}",
            (public_local_key(gap), capability, status)
        ),
        Cause::CallResolution { call, status } => {
            format!("call_resolution {:?}", (public_local_key(call), status))
        }
        Cause::CallBinding {
            call,
            callee,
            status,
        } => format!(
            "call_binding {:?}",
            (
                public_local_key(call),
                procedure_public_digest(callee),
                status
            )
        ),
        Cause::CallBindingCoverage { call, callee } => format!(
            "call_binding_coverage {:?}",
            (public_local_key(call), procedure_public_digest(callee))
        ),
        Cause::UnenteredProcedure { procedure } => {
            format!(
                "unentered_procedure {:?}",
                procedure_public_digest(procedure)
            )
        }
        Cause::SourceEvidence { point } => {
            format!("source_evidence {:?}", public_local_key(point))
        }
        Cause::SinkEvidence { point } => format!("sink_evidence {:?}", public_local_key(point)),
        Cause::LocalRuleEvidence { point } => {
            format!("local_rule_evidence {:?}", public_local_key(point))
        }
    }
}

impl ValueFlowPlan {
    /// Public identity of the exact registered plan. Unlike the host registry's
    /// allocation-sensitive hash, this uses checkout-independent procedure
    /// digests and stable carrier/event identities, so the same source, plan
    /// and query produce the same identity under any workspace root. Derived
    /// indexes and dense carrier IDs are excluded.
    pub fn public_fingerprint(&self) -> StableDigest {
        let mut digest = LengthDelimitedDigest::new(b"bifrost.value_flow.public_plan.v2");
        digest.push(format!("{:?}", procedure_public_digest(&self.root)).as_bytes());
        digest.push(self.unmodeled_call_behavior.label().as_bytes());
        digest.push(self.external_summaries.fingerprint().as_bytes());
        digest.push(format!("{:?}", self.contextual_bindings).as_bytes());
        for model in &self.curated_call_models {
            digest
                .push(format!("{:?}", procedure_public_digest(model.call.procedure())).as_bytes());
            digest.push(format!("{:?}", model.call.id()).as_bytes());
            digest.push(model.model.fingerprint().as_bytes());
        }
        for key in &self.carrier_keys {
            digest.push(key.stable_fingerprint().as_bytes());
        }
        // The solver may retain equally keyed relations in input order while
        // their proof or overwrite verdict differs. Public identity hashes
        // the rule multiset, independent of that ordering.
        let mut local_rule_entries = self
            .local_rules
            .iter()
            .map(|rule| {
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(rule.point.procedure()),
                        rule.point.id(),
                        rule.event_index,
                        rule.kind,
                        rule.transfer,
                        self.carrier_keys[rule.source.index()].stable_fingerprint(),
                        self.carrier_keys[rule.target.index()].stable_fingerprint(),
                        &rule.proof,
                        &rule.completeness,
                        rule.policy_local,
                        rule.strong_update,
                        rule.direct_cell_overwrite
                    )
                )
            })
            .collect::<Vec<_>>();
        local_rule_entries.sort_unstable();
        for entry in local_rule_entries {
            digest.push(entry.as_bytes());
        }
        for rule in &self.call_rules {
            digest.push(
                format!(
                    "{:?}",
                    (
                        rule.context
                            .calls()
                            .iter()
                            .map(public_local_key)
                            .collect::<Vec<_>>(),
                        rule.context.was_truncated(),
                        procedure_public_digest(rule.call.procedure()),
                        rule.call.id(),
                        procedure_public_digest(&rule.callee),
                        rule.kind,
                        rule.transfer,
                        self.carrier_keys[rule.source.index()].stable_fingerprint(),
                        self.carrier_keys[rule.target.index()].stable_fingerprint(),
                        &rule.proof,
                        &rule.completeness
                    )
                )
                .as_bytes(),
            );
        }
        for profile in &self.fallback_profiles {
            digest.push(
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(profile.call.procedure()),
                        profile.call.id(),
                        profile
                            .inputs
                            .iter()
                            .map(|id| self.carrier_keys[id.index()].stable_fingerprint())
                            .collect::<Vec<_>>(),
                        &profile.reachable_components,
                        profile
                            .normal_output
                            .map(|id| self.carrier_keys[id.index()].stable_fingerprint()),
                        profile
                            .exceptional_output
                            .map(|id| self.carrier_keys[id.index()].stable_fingerprint())
                    )
                )
                .as_bytes(),
            );
        }
        for binding in &self.summary_location_bindings {
            digest.push(
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(binding.call.procedure()),
                        binding.call.id(),
                        &binding.port,
                        binding
                            .carrier
                            .map(|id| self.carrier_keys[id.index()].stable_fingerprint())
                    )
                )
                .as_bytes(),
            );
        }
        for kill in &self.edge_kills {
            digest.push(
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(kill.point.procedure()),
                        kill.point.id(),
                        kill.target,
                        kill.kind,
                        kill.carrier
                            .stable_key()
                            .map(|key| key.stable_fingerprint()),
                        self.public_source_list_keys(kill.sources),
                        &kill.labels
                    )
                )
                .as_bytes(),
            );
        }
        for id in &self.source_key_order {
            let source = &self.sources[id.index()];
            digest.push(
                format!(
                    "{:?}",
                    (
                        public_event_key(source.spec.key()),
                        procedure_public_digest(source.spec.point().procedure()),
                        source.spec.point().id(),
                        source.spec.phase(),
                        source
                            .spec
                            .carrier()
                            .stable_key()
                            .map(|key| key.stable_fingerprint()),
                        source.spec.proof(),
                        source.spec.completeness(),
                        source
                            .spec
                            .dispatch_obligations()
                            .iter()
                            .map(public_local_key)
                            .collect::<Vec<_>>(),
                        source
                            .activation_triggers
                            .map(|list| self.public_source_list_keys(list))
                    )
                )
                .as_bytes(),
            );
        }
        for sink in &self.sinks {
            digest.push(
                format!(
                    "{:?}",
                    (
                        public_event_key(sink.spec.key()),
                        procedure_public_digest(sink.spec.point().procedure()),
                        sink.spec.point().id(),
                        sink.spec.phase(),
                        sink.spec
                            .carrier()
                            .stable_key()
                            .map(|key| key.stable_fingerprint()),
                        sink.spec.proof(),
                        sink.spec.completeness(),
                        sink.spec
                            .dispatch_obligations()
                            .iter()
                            .map(public_local_key)
                            .collect::<Vec<_>>()
                    )
                )
                .as_bytes(),
            );
        }
        for procedure in &self.snapshot_procedures {
            digest.push(procedure_public_digest(procedure).as_bytes());
        }
        for (call, callee) in &self.binding_pairs {
            digest.push(
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(call.procedure()),
                        call.id(),
                        procedure_public_digest(callee)
                    )
                )
                .as_bytes(),
            );
        }
        for call in &self.resolved_external_calls {
            digest.push(format!("{:?}", public_local_key(call)).as_bytes());
        }
        for call in &self.collection_cell_calls {
            digest.push(format!("{:?}", public_local_key(call)).as_bytes());
        }
        digest.push(
            format!(
                "{:?}",
                (
                    &self.discovery_status,
                    self.first_incomplete_cause
                        .as_ref()
                        .map(public_incomplete_cause),
                    self.snapshot_discoveries
                        .iter()
                        .map(public_snapshot_discovery)
                        .collect::<Vec<_>>(),
                    self.non_snapshot_discovery_complete,
                    self.endpoint_discovery_complete,
                    self.incomplete_binding_calls
                        .iter()
                        .map(public_local_key)
                        .collect::<Vec<_>>(),
                    self.ambiguous_dispatch,
                    self.discovery_complete,
                    self.structural_discovery_complete
                )
            )
            .as_bytes(),
        );
        digest.finish()
    }
    /// Admit only endpoint and ordinary local/call relations. The latter are
    /// reconstructed from the same snapshot by the composition provider.
    pub fn composition_exclusion(&self) -> Option<ValueFlowCompositionExclusion> {
        use ValueFlowCompositionExclusion as Reason;
        if self.sources.is_empty() || self.sinks.is_empty() {
            return Some(Reason::MissingEndpoint);
        }
        if self
            .sources
            .iter()
            .any(|source| source.spec.activation_triggers().is_some())
        {
            return Some(Reason::ConditionalSource);
        }
        if self
            .sources
            .iter()
            .any(|source| !source.spec.dispatch_obligations().is_empty())
            || self
                .sinks
                .iter()
                .any(|sink| !sink.spec.dispatch_obligations().is_empty())
        {
            return Some(Reason::EndpointDispatchObligation);
        }
        if !self.curated_call_models.is_empty() {
            return Some(Reason::CuratedModel);
        }
        if self.external_summaries != ExternalSemanticSummarySet::default() {
            return Some(Reason::ExternalSummary);
        }
        if !self.summary_location_bindings.is_empty() {
            return Some(Reason::SummaryLocation);
        }
        if !self.edge_kills.is_empty() {
            return Some(Reason::EdgeKill);
        }
        if self.local_rules.iter().any(|rule| rule.policy_local) {
            return Some(Reason::AuthoredLocalRule);
        }
        if self.call_rules.iter().any(|rule| {
            rule.source == rule.target
                && matches!(rule.kind, CallFlowRuleKind::NormalReturn)
                && rule.transfer.is_none()
        }) {
            return Some(Reason::ReturnedCallableCapture);
        }
        if self
            .carriers
            .iter()
            .any(|carrier| matches!(carrier, ValueFlowCarrier::Location(_)))
        {
            return Some(Reason::LocationCarrier);
        }
        None
    }
    /// Keep element values from defining the class of language-known rest
    /// parameter containers in a class-set projection. General value-flow
    /// plans retain these argument-to-formal transfers unchanged.
    pub(crate) fn without_call_value_inputs_to(
        mut self,
        container_parameters: &HashSet<ProcedurePortHandle>,
    ) -> Self {
        let container_parameter_ids = container_parameters
            .iter()
            .filter_map(|parameter| {
                self.carrier_ids
                    .get(&ValueFlowCarrier::Port(parameter.clone()))
                    .copied()
            })
            .collect::<HashSet<_>>();
        if container_parameter_ids.is_empty() {
            return self;
        }
        let mut call_rules = self.call_rules.into_vec();
        call_rules.retain(|rule| {
            rule.kind != CallFlowRuleKind::Call || !container_parameter_ids.contains(&rule.target)
        });
        self.call_rule_reverse_index = build_call_rule_reverse_index(&call_rules);
        self.call_rules = call_rules.into_boxed_slice();
        self
    }

    /// Retain only sources and transfer rules that can contribute to `demands`.
    ///
    /// This is a solve-plan slice, not a discovery slice. All carriers, sinks,
    /// semantic input status, coverage, and typed incomplete causes remain
    /// unchanged; only sources proven unable to reach a demand are omitted.
    /// The reverse walk follows the already validated, direction-aware local
    /// and call rules. Call fallback profiles add the conservative
    /// input-to-result relation used by unmodeled and externally summarized
    /// calls, so a summary-controlled boundary cannot be mistaken for an
    /// irrelevant local computation.
    pub(crate) fn retain_flows_reaching(
        mut self,
        demands: impl IntoIterator<Item = ValueFlowCarrier>,
    ) -> Self {
        if self.sinks.is_empty() {
            return self;
        }
        let mut relevant = demands
            .into_iter()
            .filter_map(|carrier| self.carrier_ids.get(&carrier).copied())
            .collect::<HashSet<_>>();
        relevant.extend(self.sinks.iter().map(|sink| sink.carrier));
        relevant.extend(
            self.edge_kills
                .iter()
                .filter_map(|kill| self.carrier_ids.get(&kill.carrier).copied()),
        );
        // A retained summary-location binding may be read or written by a
        // semantic summary without a concrete local rule spelling that
        // transfer. Keep its component demanded rather than trying to infer a
        // smaller contract from summary internals.
        relevant.extend(
            self.summary_location_bindings
                .iter()
                .filter_map(|binding| binding.carrier),
        );
        // The root's procedure ports and all abstract locations are public
        // summary and heap boundaries. They may be demanded by a caller,
        // persisted summary, or later refinement even when this root has no
        // local sink on the same carrier. Callee ports are internal to this
        // root solve, however: exact call rules, fallback profiles, and
        // summary-location bindings above retain the ones that can contribute
        // to a demanded root boundary or receiver observation.
        relevant.extend(
            self.carriers
                .iter()
                .enumerate()
                .filter(|(_, carrier)| {
                    matches!(carrier, ValueFlowCarrier::Location(_))
                        || matches!(carrier, ValueFlowCarrier::Port(port) if port.procedure() == &self.root)
                })
                .map(|(index, _)| {
                    ValueFlowCarrierId::try_from_index(index)
                        .expect("a retained carrier ID fits u32")
                }),
        );

        let mut changed = true;
        while changed {
            changed = false;
            for rule in self.local_rules.iter().rev() {
                if relevant.contains(&rule.target) && relevant.insert(rule.source) {
                    changed = true;
                }
            }
            for rule in self.call_rules.iter().rev() {
                if relevant.contains(&rule.target) && relevant.insert(rule.source) {
                    changed = true;
                }
            }
            for profile in &self.fallback_profiles {
                let output_is_relevant = profile
                    .normal_output
                    .into_iter()
                    .chain(profile.exceptional_output)
                    .any(|output| relevant.contains(&output));
                if output_is_relevant {
                    for input in &profile.inputs {
                        if relevant.insert(*input) {
                            changed = true;
                        }
                    }
                }
            }
        }

        // Source facts that cannot reach any demand cannot affect a class-set
        // observation. Removing them is important as well as removing their
        // transfer rules: reusable-summary preparation otherwise still stages
        // every dead source witness and can exhaust the solver before the
        // smaller rule graph is evaluated. Keep all source-driven guard
        // machinery conservative by retaining every edge-kill carrier above;
        // sources named by a retained kill are therefore already relevant.
        let mut retained_source_ids = self
            .sources
            .iter()
            .filter_map(|source| relevant.contains(&source.carrier).then_some(source.id))
            .collect::<HashSet<_>>();
        retained_source_ids.extend(
            self.edge_kills
                .iter()
                .flat_map(|kill| self.source_list(kill.sources))
                .copied(),
        );
        let mut changed = true;
        while changed {
            changed = false;
            for source in &self.sources {
                if retained_source_ids.contains(&source.id)
                    && let Some(triggers) = &source.activation_triggers
                {
                    for trigger in self.source_list(*triggers) {
                        changed |= retained_source_ids.insert(*trigger);
                    }
                }
            }
        }
        let mut old_to_new_source_ids = HashMap::default();
        let mut sources = Vec::new();
        for source in &self.sources {
            if retained_source_ids.contains(&source.id) {
                let id = ValueFlowSourceId::try_from_index(sources.len())
                    .expect("a retained source ID fits u32");
                old_to_new_source_ids.insert(source.id, id);
                let mut source = source.clone();
                source.id = id;
                sources.push(source);
            }
        }
        let mut source_lists = ValueFlowSourceLists::default();
        let mut list_remap = HashMap::default();
        for list in sources
            .iter()
            .filter_map(|source| source.activation_triggers)
            .chain(self.edge_kills.iter().map(|kill| kill.sources))
        {
            list_remap.entry(list).or_insert_with(|| {
                source_lists.intern(
                    self.source_list(list)
                        .iter()
                        .map(|id| {
                            *old_to_new_source_ids
                                .get(id)
                                .expect("retained source keeps its dependencies")
                        })
                        .collect(),
                )
            });
        }
        for source in &mut sources {
            source.activation_triggers = source.activation_triggers.map(|list| list_remap[&list]);
            if let Some(list) = source.activation_triggers {
                source.spec = source.spec.clone().when_sources_reach(list);
            }
        }
        for kill in &mut self.edge_kills {
            kill.sources = list_remap[&kill.sources];
        }
        self.source_lists = source_lists.into_lists();
        self.source_key_order = source_key_order(&sources);
        self.sources = sources.into_boxed_slice();
        self.source_index = build_observation_index(&self.sources, |source| ObservationKey {
            point: source.spec.point().clone(),
            phase: source.spec.phase(),
        });
        self.edge_kill_index = build_edge_kill_index(&self.edge_kills, &self.carrier_ids)
            .expect("retained kills keep their carriers");

        self.local_rules = self
            .local_rules
            .iter()
            .filter(|rule| relevant.contains(&rule.target))
            .cloned()
            .collect();
        self.call_rules = self
            .call_rules
            .iter()
            .filter(|rule| relevant.contains(&rule.target))
            .cloned()
            .collect();
        self.local_rule_point_index = build_local_rule_point_index(&self.local_rules);
        self.call_rule_reverse_index = build_call_rule_reverse_index(&self.call_rules);
        // Keep the original fallback components and profiles. They are a
        // conservative boundary contract and participate in reusable-summary
        // identity; deriving them from the smaller execution slice would turn
        // an optimization into a semantic change.
        self
    }

    pub fn try_new(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::try_new_with_edge_kills(root, snapshots, bindings, sources, sinks, Vec::new())
    }

    pub fn try_new_with_edge_kills(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_call_behavior_and_edge_kills(
            root,
            snapshots,
            bindings,
            sources,
            sinks,
            edge_kills,
            UnmodeledCallBehavior::default(),
        )
    }

    pub fn with_call_behavior(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        unmodeled_call_behavior: UnmodeledCallBehavior,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_limits_and_call_behavior(
            root,
            snapshots,
            bindings,
            sources,
            sinks,
            ValueFlowPlanLimits::default(),
            unmodeled_call_behavior,
        )
    }

    pub fn with_call_behavior_and_edge_kills(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
        unmodeled_call_behavior: UnmodeledCallBehavior,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_call_behavior_and_edge_kills_and_resolved_external_calls(
            root,
            snapshots,
            bindings,
            sources,
            sinks,
            edge_kills,
            unmodeled_call_behavior,
            Vec::new(),
        )
    }

    /// Treat exact resolver-owned external boundaries as call resolutions
    /// while classifying only their matching call-site gaps. Their transfer
    /// behavior remains governed by the external summary set installed later.
    #[allow(clippy::too_many_arguments)]
    pub fn with_call_behavior_and_edge_kills_and_resolved_external_calls(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
        unmodeled_call_behavior: UnmodeledCallBehavior,
        resolved_external_calls: Vec<CallSiteHandle>,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_limits_and_call_behavior_and_edge_kills_and_resolved_external_calls(
            root,
            snapshots,
            bindings,
            sources.into(),
            sinks,
            edge_kills,
            ValueFlowPlanLimits::default(),
            unmodeled_call_behavior,
            resolved_external_calls,
            ExternalSemanticSummarySet::default(),
            &[],
        )
    }

    /// Bind models before freezing carrier IDs. Projected endpoints introduce
    /// exact component demands that native snapshots need not already contain.
    #[allow(clippy::too_many_arguments)]
    pub fn with_external_summary_inputs(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
        unmodeled_call_behavior: UnmodeledCallBehavior,
        resolved_external_calls: Vec<CallSiteHandle>,
        summaries: ExternalSemanticSummarySet,
        boundaries: &[DispatchBoundary],
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_limits_and_call_behavior_and_edge_kills_and_resolved_external_calls(
            root,
            snapshots,
            bindings,
            sources.into(),
            sinks,
            edge_kills,
            ValueFlowPlanLimits::default(),
            unmodeled_call_behavior,
            resolved_external_calls,
            summaries,
            boundaries,
        )
    }

    pub fn with_limits_and_call_behavior(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        limits: ValueFlowPlanLimits,
        unmodeled_call_behavior: UnmodeledCallBehavior,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_limits_and_call_behavior_and_edge_kills(
            root,
            snapshots,
            bindings,
            sources,
            sinks,
            Vec::new(),
            limits,
            unmodeled_call_behavior,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_limits_and_call_behavior_and_edge_kills(
        root: ProcedureHandle,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: impl Into<ValueFlowSources>,
        sinks: Vec<ValueFlowSinkSpec>,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
        limits: ValueFlowPlanLimits,
        unmodeled_call_behavior: UnmodeledCallBehavior,
    ) -> Result<Self, ValueFlowPlanError> {
        Self::with_limits_and_call_behavior_and_edge_kills_and_resolved_external_calls(
            root,
            snapshots,
            bindings,
            sources.into(),
            sinks,
            edge_kills,
            limits,
            unmodeled_call_behavior,
            Vec::new(),
            ExternalSemanticSummarySet::default(),
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_limits_and_call_behavior_and_edge_kills_and_resolved_external_calls(
        root: ProcedureHandle,
        mut snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        mut bindings: Vec<ValueFlowInput<CallBindings>>,
        sources: ValueFlowSources,
        mut sinks: Vec<ValueFlowSinkSpec>,
        mut edge_kills: Vec<ValueFlowEdgeKillSpec>,
        limits: ValueFlowPlanLimits,
        unmodeled_call_behavior: UnmodeledCallBehavior,
        resolved_external_calls: Vec<CallSiteHandle>,
        external_summaries: ExternalSemanticSummarySet,
        boundaries: &[DispatchBoundary],
    ) -> Result<Self, ValueFlowPlanError> {
        validate_external_summaries(&external_summaries, &root, unmodeled_call_behavior)?;
        let endpoint_projections = has_endpoint_projections(&external_summaries);
        let ValueFlowSources {
            specs: sources,
            lists: source_lists,
        } = sources;
        if sources.len() > limits.max_sources || sinks.len() > limits.max_sinks {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        if snapshots.iter().any(|input| {
            !input.value().context().calls().is_empty() || input.value().context().was_truncated()
        }) || bindings
            .iter()
            .any(|input| input.value().context().was_truncated())
        {
            return Err(ValueFlowPlanError::ContextSensitiveInputUnsupported);
        }
        snapshots.sort_by(|left, right| compare_snapshots(left.value(), right.value()));
        bindings.sort_by(|left, right| compare_bindings(left.value(), right.value()));
        sinks.sort_by(|left, right| left.key().cmp(right.key()));
        if duplicate_source_keys(&sources)
            || adjacent_duplicate(sinks.iter().map(ValueFlowSinkSpec::key))
        {
            return Err(ValueFlowPlanError::DuplicateEventKey);
        }
        validate_source_lists(&sources, &edge_kills, &source_lists)?;
        edge_kills.sort_by(|left, right| compare_edge_kills(left, right, &sources, &source_lists));
        edge_kills.dedup();

        let mount = root.artifact().key().mount();
        let mut discovery_status = SemanticInputStatus::Complete;
        let ambiguous_dispatch = snapshots.iter().any(|input| {
            input
                .value()
                .procedure()
                .semantics()
                .gaps()
                .iter()
                .any(|gap| {
                    gap.kind == SemanticGapKind::Ambiguous
                        && gap.impacts.contains(SemanticGapImpact::DispatchCoverage)
                })
        });
        let mut discovery_complete = true;
        let mut structural_discovery_complete = true;
        let mut first_incomplete_cause: Option<ValueFlowIncompleteCause> = None;
        let mut incomplete_causes = Vec::new();
        let mut carrier_candidates = Vec::new();
        let mut relation_count = 0usize;
        let mut relation_admission = PlanRelationAdmission::new(limits.max_relations);
        let mut unavailable_receivers = Vec::new();
        for input in &snapshots {
            for receiver in input.value().member_receivers() {
                if receiver.preparation()
                    != Some(crate::analyzer::semantic::MemberReceiverPreparation::CopyValue)
                    && receiver.storage().is_empty()
                {
                    unavailable_receivers.push(BoundSummaryLocationBinding {
                        call: receiver.call().clone(),
                        port: SummaryPort::Receiver,
                        carrier: None,
                    });
                }
            }
        }
        unavailable_receivers.sort_by(|left, right| {
            compare_calls(&left.call, &right.call).then_with(|| left.port.cmp(&right.port))
        });
        unavailable_receivers.dedup();
        if unavailable_receivers.len() > MAX_SUMMARY_BOUNDARY_BINDINGS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let mut resolved_external_calls = resolved_external_calls;
        resolved_external_calls.sort_by(compare_calls);
        resolved_external_calls
            .dedup_by(|left, right| compare_calls(left, right) == Ordering::Equal);
        for call in &resolved_external_calls {
            validate_mount(call.procedure(), mount)?;
            if call.procedure().semantics().call_site(call.id()).is_none() {
                return Err(ValueFlowPlanError::StaleExternalCallResolution);
            }
        }
        let mut payload_calls = Vec::new();
        let mut payload_projections = Vec::new();
        for input in &snapshots {
            let snapshot = input.value();
            let procedure = snapshot.procedure();
            if let Some(identity) = snapshot.payload_projection().identity {
                payload_projections.push((procedure.clone(), identity));
                for row in procedure.semantics().call_sites() {
                    let call = procedure.call_site_handle(row.id).expect("a live call");
                    if let Some(path) = snapshot.payload_projection().constructor_path(&call) {
                        payload_calls.push((call, path.clone()));
                    }
                }
            }
        }
        payload_calls.sort_by(|left, right| compare_calls(&left.0, &right.0));
        payload_calls.dedup_by(|left, right| compare_calls(&left.0, &right.0) == Ordering::Equal);
        let mut collection_cell_calls = snapshots
            .iter()
            .flat_map(|input| input.value().collection_cells())
            .map(|binding| binding.call().clone())
            .collect::<Vec<_>>();
        collection_cell_calls.sort_by(compare_calls);
        collection_cell_calls.dedup_by(|left, right| compare_calls(left, right) == Ordering::Equal);
        let resolved_external_call_set = resolved_external_calls
            .iter()
            .cloned()
            .collect::<HashSet<_>>();
        let snapshot_procedures = snapshots
            .iter()
            .map(|input| input.value().procedure().clone())
            .collect::<Vec<_>>();
        let snapshot_selection_domains = snapshots
            .iter()
            .map(|input| {
                (
                    input.value().context().clone(),
                    input.value().selected_entry_gap(),
                )
            })
            .collect::<Vec<_>>();
        let contextual_bindings = bindings
            .iter()
            .any(|input| !input.value().context().calls().is_empty());
        let binding_pairs = bindings
            .iter()
            .map(|input| (input.value().call().clone(), input.value().callee().clone()))
            .collect::<Vec<_>>();
        // An exhaustive candidate-specific receiver proof may also prove that
        // resolver alternatives cannot be entered by that call. Preserve that
        // negative identity evidence so an endpoint in an excluded anonymous
        // sibling does not make an otherwise closed plan inconclusive. Merely
        // mounting a lexical child still proves nothing: #2640 shapes without
        // this explicit exclusion continue to report an unentered procedure.
        let excluded = bindings
            .iter()
            .filter(|input| {
                !contextual_bindings
                    && input.status().is_complete()
                    && input.value().coverage() == CandidateCoverage::Exhaustive
                    && !input.value().context().was_truncated()
            })
            .flat_map(|input| input.value().candidate().excluded_targets())
            .map(ProcedureHandle::durable_key)
            .collect::<HashSet<_>>();
        let mut non_snapshot_discovery_complete = true;
        let mut endpoint_discovery_complete = true;
        let mut incomplete_binding_calls: Vec<CallSiteHandle> = Vec::new();
        let mut pending_call_location_rules = Vec::new();
        let mut binding_complete = HashMap::<CallSiteHandle, bool>::default();
        for input in &bindings {
            let complete = input.status().is_complete()
                && input.value().coverage() == CandidateCoverage::Exhaustive
                && !input.value().context().was_truncated();
            binding_complete
                .entry(input.value().call().clone())
                .and_modify(|value| *value &= complete)
                .or_insert(complete);
        }
        // The procedures the solve can actually visit (#2640). An IDE solve
        // seeds at the root's entry point and reaches every other procedure
        // through a mounted call binding's flow rules, so a mounted procedure
        // that is neither the root nor any binding's callee holds no reachable
        // program point. A region mounts such a procedure when it is lexically
        // part of the region but nothing in the region dispatches to it: a
        // lambda, closure, or block body whose invocation resolves to an
        // interface method or a runtime block rather than to the body itself.
        // Before nested bodies were mounted, every snapshot was the root or
        // some binding's callee, so this set changes nothing for the plans that
        // already existed.
        //
        // Membership is durable identity -- artifact key plus procedure ID --
        // not handle identity, because a binding's callee handle comes from the
        // oracle and a snapshot's procedure handle from discovery, and the two
        // can name one procedure through two materializations of its file
        // (#2289). Comparing handles would then read a genuinely entered
        // procedure as unreachable and abstain a decidable region.
        let entered = std::iter::once(&root)
            .chain(binding_pairs.iter().map(|(_, callee)| callee))
            .map(ProcedureHandle::durable_key)
            .collect::<HashSet<_>>();
        let mut caller_origins = CallerOriginIndexes::default();
        // Same region inputs for every snapshot; retain success and refusal alike.
        let region_dependencies = std::cell::OnceCell::new();
        let mut snapshot_discoveries = Vec::with_capacity(snapshots.len());
        for input in &snapshots {
            validate_mount(input.value().procedure(), mount)?;
            // An unentered procedure's own input quality cannot change a
            // verdict, because no point in it is reachable. Its relations still
            // mount, but it opens no discovery here; otherwise a lambda with an
            // unlowered construct would abstain a region that never runs it.
            // What the region must not do is decide an endpoint bound inside
            // one, and the source and sink loops below catch exactly that.
            let entered_procedure = entered.contains(&input.value().procedure().durable_key());
            // A typed incomplete snapshot can still be answered by this plan's
            // own exact call evidence: call-target gaps by complete resolution
            // (#1952), or a formal constant-index identity by its exact caller
            // binding (#2856). The classifier closes only the matching gap
            // partition; every residual gap stays open.
            let discovery = if !entered_procedure
                || (input.status().is_complete()
                    && input.value().coverage() == CandidateCoverage::Exhaustive)
            {
                SnapshotDiscovery::Complete
            } else if !input.status().is_complete()
                && input.value().coverage() == CandidateCoverage::Open
            {
                match classify_snapshot_openness(
                    input.value(),
                    &binding_complete,
                    &bindings,
                    &snapshots,
                    limits,
                    &sources,
                    &sinks,
                    &mut caller_origins,
                    &region_dependencies,
                    &resolved_external_call_set,
                    input.status(),
                    &mut incomplete_causes,
                ) {
                    SnapshotOpenness::Refinable(residual) if residual.is_empty() => {
                        SnapshotDiscovery::Complete
                    }
                    SnapshotOpenness::Refinable(residual) => SnapshotDiscovery::Refinable {
                        calls: residual.into_boxed_slice(),
                    },
                    SnapshotOpenness::Blocked(gap) => SnapshotDiscovery::Incomplete { gap },
                }
            } else {
                SnapshotDiscovery::Incomplete { gap: None }
            };
            let refined = discovery == SnapshotDiscovery::Complete && !input.status().is_complete();
            let complete = discovery == SnapshotDiscovery::Complete;
            if entered_procedure && !refined {
                discovery_status = discovery_status.merge(input.status());
            }
            if !complete {
                let cause = match &discovery {
                    SnapshotDiscovery::Refinable { calls } => {
                        let call = calls
                            .first()
                            .expect("a non-complete refinable snapshot retains a residual call")
                            .clone();
                        ValueFlowIncompleteCause::CallResolution {
                            call,
                            status: input.status(),
                        }
                    }
                    SnapshotDiscovery::Incomplete {
                        gap: Some((gap, capability)),
                    } => ValueFlowIncompleteCause::SemanticGap {
                        gap: gap.clone(),
                        capability: *capability,
                        status: input.status(),
                    },
                    SnapshotDiscovery::Incomplete { gap: None }
                        if !input.status().is_complete() =>
                    {
                        ValueFlowIncompleteCause::Snapshot {
                            procedure: input.value().procedure().clone(),
                            status: input.status(),
                        }
                    }
                    SnapshotDiscovery::Incomplete { gap: None } => {
                        ValueFlowIncompleteCause::SnapshotCoverage {
                            procedure: input.value().procedure().clone(),
                        }
                    }
                    SnapshotDiscovery::Complete => {
                        unreachable!("a complete snapshot discovery cannot be incomplete")
                    }
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            snapshot_discoveries.push(discovery);
            discovery_complete &= complete;
            append_snapshot_relation_carriers(
                input.value(),
                &mut carrier_candidates,
                &mut relation_admission,
            )?;
            relation_count += input.value().relations().len();
            // Curated call models can transfer through a temporary receiver or
            // result before either value participates in a local relation, and
            // authored external summaries can transfer a receiver or argument
            // into a call result even when the language adapter emitted no
            // ordinary value-flow relation for that result. Dispatch refinement
            // happens after this plan is constructed, so the declared target
            // shape cannot decide which calls will acquire a model. Keep every
            // structured call port in the demand set so a later model install
            // can bind the exact value instead of treating the transfer as
            // carrierless. The carrier index remains bounded by max_carriers.
            let procedure = input.value().procedure();
            for call in procedure.semantics().call_sites() {
                std::iter::once(call.callee)
                    .chain(call.receiver)
                    .chain(call.arguments.iter().map(|argument| argument.value))
                    .chain(call.normal_result_values())
                    .chain(call.thrown)
                    .filter_map(|value| procedure.value_handle(value))
                    .map(ValueFlowCarrier::for_value)
                    .for_each(|carrier| carrier_candidates.push(carrier));
            }
        }
        for input in &bindings {
            validate_mount(input.value().call().procedure(), mount)?;
            validate_mount(input.value().callee(), mount)?;
            for entering in input.value().context().calls() {
                validate_mount(entering.procedure(), mount)?;
            }
            discovery_status = discovery_status.merge(input.status());
            if !input.status().is_complete() {
                let cause = ValueFlowIncompleteCause::CallBinding {
                    call: input.value().call().clone(),
                    callee: input.value().callee().clone(),
                    status: input.status(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            } else if input.value().coverage() != CandidateCoverage::Exhaustive
                || input.value().context().was_truncated()
            {
                let cause = ValueFlowIncompleteCause::CallBindingCoverage {
                    call: input.value().call().clone(),
                    callee: input.value().callee().clone(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            let complete = input.status().is_complete()
                && input.value().coverage() == CandidateCoverage::Exhaustive
                && !input.value().context().was_truncated();
            non_snapshot_discovery_complete &= complete;
            if !complete
                && !incomplete_binding_calls
                    .iter()
                    .any(|call| compare_calls(call, input.value().call()) == Ordering::Equal)
            {
                incomplete_binding_calls.push(input.value().call().clone());
            }
            discovery_complete &= complete;
            structural_discovery_complete &= !input.value().context().was_truncated();
            for binding in input.value().bindings() {
                let count = call_binding_rule_count(binding);
                append_binding_carriers(binding, &mut carrier_candidates, &mut relation_admission)?;
                relation_count += count;
            }
        }
        // Whole-value call rules above are sufficient for scalar values, but a
        // formal slice/array view also names element locations. Project those
        // locations only when both sides of the exact binding have structured
        // snapshot evidence. Open bindings remain represented by their normal
        // conservative value rules and never acquire an optimistic location
        // transfer here.
        let call_storage_indexes: HashMap<_, _> = snapshots
            .iter()
            .map(|input| {
                let snapshot = input.value();
                (
                    snapshot.procedure().clone(),
                    CallStorageRelationIndex::new(snapshot),
                )
            })
            .collect();
        // This is an operational construction bound, independent of final
        // emitted row count, like the endpoint projection work ceiling.
        let mut membership_admission = PlanRelationAdmission::new(limits.max_relations);
        let mut global_construction = GlobalLocationConstruction::new(limits.max_relations);
        let global_reach = global_location_reach(
            &snapshots,
            &bindings,
            &mut membership_admission,
            &mut global_construction,
        )?;
        for input in &bindings {
            let mut output = InitialCallLocationRules {
                rules: &mut pending_call_location_rules,
                admission: &mut relation_admission,
            };
            if !append_projected_call_location_rules(
                input.value(),
                &snapshots,
                &call_storage_indexes,
                limits,
                &mut caller_origins,
                &mut output,
                &[],
            )? {
                discovery_complete = false;
                non_snapshot_discovery_complete = false;
                discovery_status = discovery_status.merge(SemanticInputStatus::Unknown);
                if !incomplete_binding_calls
                    .iter()
                    .any(|call| compare_calls(call, input.value().call()) == Ordering::Equal)
                {
                    incomplete_binding_calls.push(input.value().call().clone());
                }
                let cause = ValueFlowIncompleteCause::CallBindingCoverage {
                    call: input.value().call().clone(),
                    callee: input.value().callee().clone(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            append_global_call_location_rules(
                input.value(),
                &snapshots,
                &global_reach,
                &mut output,
            )?;
        }
        drop(global_reach);
        let EndpointProjectionAdmission {
            rules: projection_rules,
            incomplete_bindings,
        } = admit_endpoint_projection_carriers(
            &snapshots,
            &external_summaries,
            boundaries,
            &resolved_external_calls,
            &mut carrier_candidates,
            limits,
            &bindings,
            &call_storage_indexes,
            &mut caller_origins,
            &mut pending_call_location_rules,
            &mut relation_admission,
        )?;
        for (call, callee) in incomplete_bindings {
            discovery_complete = false;
            non_snapshot_discovery_complete = false;
            discovery_status = discovery_status.merge(SemanticInputStatus::Unknown);
            if !incomplete_binding_calls
                .iter()
                .any(|held| compare_calls(held, &call) == Ordering::Equal)
            {
                incomplete_binding_calls.push(call.clone());
            }
            let cause = ValueFlowIncompleteCause::CallBindingCoverage { call, callee };
            first_incomplete_cause.get_or_insert_with(|| cause.clone());
            incomplete_causes.push(cause);
        }
        drop(caller_origins);
        relation_count += pending_call_location_rules.len();
        append_pending_call_carriers(
            &pending_call_location_rules,
            &mut carrier_candidates,
            &mut relation_admission,
        );
        // An endpoint observed in a procedure the solve cannot enter was not
        // analyzed: a sink there can never report, and calling the region clean
        // would claim a verdict for a site the solve never visited (#2640).
        let mut source_events = sources.iter().collect::<Vec<_>>();
        source_events.sort_unstable_by(|left, right| left.key().cmp(right.key()));
        for source in source_events {
            validate_event(source.point(), source.carrier(), mount)?;
            let evidence_complete = matches!(source.proof(), ProofStatus::Proven)
                && matches!(source.completeness(), EvidenceCompleteness::Complete);
            let entered_procedure = entered.contains(&source.point().procedure().durable_key());
            let excluded_procedure = excluded.contains(&source.point().procedure().durable_key());
            if !evidence_complete {
                let cause = ValueFlowIncompleteCause::SourceEvidence {
                    point: source.point().clone(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            } else if !entered_procedure && !excluded_procedure {
                let cause = ValueFlowIncompleteCause::UnenteredProcedure {
                    procedure: source.point().procedure().clone(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            let complete = evidence_complete && (entered_procedure || excluded_procedure);
            non_snapshot_discovery_complete &= complete;
            endpoint_discovery_complete &= complete;
            discovery_complete &= complete;
            structural_discovery_complete &= evidence_complete;
            carrier_candidates.push(source.carrier().clone());
        }
        for sink in &sinks {
            validate_event(sink.point(), sink.carrier(), mount)?;
            let evidence_complete = matches!(sink.proof(), ProofStatus::Proven)
                && matches!(sink.completeness(), EvidenceCompleteness::Complete);
            let entered_procedure = entered.contains(&sink.point().procedure().durable_key());
            let excluded_procedure = excluded.contains(&sink.point().procedure().durable_key());
            if !evidence_complete {
                let cause = ValueFlowIncompleteCause::SinkEvidence {
                    point: sink.point().clone(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            } else if !entered_procedure && !excluded_procedure {
                let cause = ValueFlowIncompleteCause::UnenteredProcedure {
                    procedure: sink.point().procedure().clone(),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            let complete = evidence_complete && (entered_procedure || excluded_procedure);
            non_snapshot_discovery_complete &= complete;
            endpoint_discovery_complete &= complete;
            discovery_complete &= complete;
            structural_discovery_complete &= evidence_complete;
            carrier_candidates.push(sink.carrier().clone());
        }
        for kill in &edge_kills {
            validate_event(&kill.point, &kill.carrier, mount)?;
            let edge_exists = kill
                .point
                .procedure()
                .semantics()
                .successor_edges(kill.point.id())
                .any(|(_, edge)| edge.target_point == kill.target && edge.kind == kill.kind);
            if !edge_exists {
                return Err(ValueFlowPlanError::InvalidEdgeKill);
            }
            carrier_candidates.push(kill.carrier.clone());
        }
        relation_count += projection_rules.len();
        assert_eq!(relation_count, relation_admission.count);
        assert!(relation_count <= limits.max_relations);
        debug_assert_eq!(
            first_incomplete_cause.is_some(),
            !discovery_complete,
            "the retained cause and discovery completeness must agree"
        );

        let CarrierIndex {
            carriers,
            carrier_keys,
            carrier_ids,
        } = assign_carrier_ids(carrier_candidates, limits.max_carriers)?;

        let mut local_rules = Vec::new();
        for input in snapshots {
            let (snapshot, _) = input.into_parts();
            for relation in snapshot.relations() {
                if endpoint_projections
                    && projected_model_read_collapse(relation, boundaries, &external_summaries)
                {
                    continue;
                }
                local_rules.push(LocalFlowRule {
                    point: relation.point().clone(),
                    event_index: relation.event_index(),
                    kind: relation.kind,
                    transfer: relation.transfer,
                    source: lookup_carrier(&carrier_ids, &relation.source)?,
                    target: lookup_carrier(&carrier_ids, &relation.target)?,
                    proof: relation.proof.clone(),
                    completeness: relation.completeness.clone(),
                    policy_local: false,
                    strong_update: relation.strong_update,
                    direct_cell_overwrite: relation.direct_cell_overwrite,
                    joins_same_event_alternative: false,
                });
            }
        }
        for (relation, source, target) in projection_rules {
            local_rules.push(LocalFlowRule {
                point: relation.point,
                event_index: relation.event_index,
                kind: relation.kind,
                transfer: relation.transfer,
                source: *carrier_ids
                    .get(&source)
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                target: *carrier_ids
                    .get(&target)
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                proof: relation.proof,
                completeness: relation.completeness,
                policy_local: false,
                strong_update: relation.strong_update,
                direct_cell_overwrite: relation.direct_cell_overwrite,
                joins_same_event_alternative: false,
            });
        }
        local_rules.sort_by(compare_local_rules);
        local_rules.dedup();
        mark_same_event_joins(&mut local_rules);

        let mut call_rules = Vec::new();
        for input in &bindings {
            append_call_rules(input.value(), &carrier_ids, &mut call_rules)?;
        }
        for rule in pending_call_location_rules {
            call_rules.push(CallFlowRule {
                context: rule.context,
                transfer: None,
                call: rule.call,
                callee: rule.callee,
                kind: rule.kind,
                source: *carrier_ids
                    .get(&rule.source)
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                target: *carrier_ids
                    .get(&rule.target)
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                proof: rule.proof,
                completeness: rule.completeness,
            });
        }
        call_rules.sort_by(compare_call_rules);
        merge_duplicate_call_rules(&mut call_rules);

        let carrier_components = build_carrier_components(carriers.len(), &local_rules);
        let fallback_locations =
            build_fallback_location_index(&carriers, &carrier_ids, &carrier_components);
        let fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&root)
                .chain(snapshot_procedures.iter())
                .collect::<Vec<_>>(),
            &carrier_ids,
            &carrier_components,
        );

        let edge_kill_index = build_edge_kill_index(&edge_kills, &carrier_ids)?;
        let bound_sources = sources
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                Ok(BoundValueFlowSource {
                    id: ValueFlowSourceId::try_from_index(index)
                        .map_err(|_| ValueFlowPlanError::SourceIdOverflow)?,
                    carrier: *carrier_ids
                        .get(spec.carrier())
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                    activation_triggers: spec.activation_triggers(),
                    spec,
                })
            })
            .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;
        let bound_sinks = sinks
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                Ok(BoundValueFlowSink {
                    id: ValueFlowSinkId::try_from_index(index)
                        .map_err(|_| ValueFlowPlanError::SinkIdOverflow)?,
                    carrier: *carrier_ids
                        .get(spec.carrier())
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                    spec,
                })
            })
            .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;

        let local_rule_point_index = build_local_rule_point_index(&local_rules);
        let call_rule_reverse_index = build_call_rule_reverse_index(&call_rules);
        let source_index = build_observation_index(&bound_sources, |source| ObservationKey {
            point: source.spec.point().clone(),
            phase: source.spec.phase(),
        });
        let sink_index = build_observation_index(&bound_sinks, |sink| ObservationKey {
            point: sink.spec.point().clone(),
            phase: sink.spec.phase(),
        });
        let infeasible_points =
            constant_infeasible_points(std::iter::once(&root).chain(snapshot_procedures.iter()));
        let snapshot_completeness =
            SnapshotCompletenessIndex::new(&snapshot_procedures, &snapshot_discoveries);
        incomplete_binding_calls.sort_by(compare_calls);
        incomplete_binding_calls
            .dedup_by(|left, right| compare_calls(left, right) == Ordering::Equal);
        // Successful global-closure setup has already admitted every binding.
        debug_assert!(binding_pairs.len() <= limits.max_relations);
        let call_binding_index = CallBindingIndex::new(&binding_pairs, &incomplete_binding_calls);
        Ok(Self {
            guard_projection_mode: Default::default(),
            root,
            unmodeled_call_behavior,
            endpoint_projections,
            external_summaries,
            curated_call_models: Box::default(),
            interference_shared_carriers: interference_shared_carriers(&carriers),
            carriers: carriers.into_boxed_slice(),
            carrier_keys: carrier_keys.into_boxed_slice(),
            carrier_ids,
            local_rules: local_rules.into_boxed_slice(),
            local_rule_point_index,
            call_rules: call_rules.into_boxed_slice(),
            contextual_bindings,
            call_rule_reverse_index,
            fallback_profiles: fallback_profiles.into_boxed_slice(),
            fallback_locations,
            summary_location_bindings: unavailable_receivers.into_boxed_slice(),
            source_key_order: source_key_order(&bound_sources),
            sources: bound_sources.into_boxed_slice(),
            source_index,
            sinks: bound_sinks.into_boxed_slice(),
            sink_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            infeasible_points,
            snapshot_procedures: snapshot_procedures.into_boxed_slice(),
            binding_pairs: binding_pairs.into_boxed_slice(),
            call_binding_index,
            resolved_external_calls: resolved_external_calls.into_boxed_slice(),
            collection_cell_calls: collection_cell_calls.into_boxed_slice(),
            payload_calls: payload_calls.into_boxed_slice(),
            payload_projections: payload_projections.into_boxed_slice(),
            discovery_status,
            first_incomplete_cause,
            incomplete_causes: canonical_incomplete_causes(incomplete_causes),
            snapshot_discoveries: snapshot_discoveries.into_boxed_slice(),
            snapshot_completeness,
            snapshot_selection_domains: snapshot_selection_domains.into_boxed_slice(),
            non_snapshot_discovery_complete,
            endpoint_discovery_complete,
            incomplete_binding_calls: incomplete_binding_calls.into_boxed_slice(),
            ambiguous_dispatch,
            discovery_complete,
            structural_discovery_complete,
            owner: Arc::new(()),
        })
    }

    pub(crate) const fn endpoint_projections_enabled(&self) -> bool {
        self.endpoint_projections
    }

    pub(crate) fn interference_may_modify_carrier(
        &self,
        procedure: &ProcedureHandle,
        carrier: ValueFlowCarrierId,
    ) -> bool {
        self.carrier(carrier)
            .is_some_and(|value| matches!(value, ValueFlowCarrier::Location(_)))
            && (self.carrier(carrier).and_then(ValueFlowCarrier::procedure) != Some(procedure)
                || self.interference_shared_carriers[carrier.index()])
    }

    /// Set once by the policy plan constructor; projection readers inherit it.
    pub fn with_guard_projection_mode(
        mut self,
        mode: crate::analyzer::semantic::partial_flow::GuardProjectionMode,
    ) -> Self {
        self.guard_projection_mode = mode;
        self
    }

    pub const fn guard_projection_mode(
        &self,
    ) -> crate::analyzer::semantic::partial_flow::GuardProjectionMode {
        self.guard_projection_mode
    }

    pub fn root(&self) -> &ProcedureHandle {
        &self.root
    }

    /// Visit every concrete semantic artifact allocation retained by handles
    /// in this immutable plan. Duplicate allocations are intentional: bounded
    /// host registries deduplicate them while accounting and validating.
    pub fn for_each_retained_artifact(&self, mut visit: impl FnMut(&Arc<SemanticArtifact>)) {
        visit(self.root.artifact());
        for procedure in &self.snapshot_procedures {
            visit(procedure.artifact());
        }
        for (call, callee) in &self.binding_pairs {
            visit(call.procedure().artifact());
            visit(callee.artifact());
        }
        for call in &self.resolved_external_calls {
            visit(call.procedure().artifact());
        }
        for call in &self.collection_cell_calls {
            visit(call.procedure().artifact());
        }
        for carrier in &self.carriers {
            carrier.for_each_retained_artifact(&mut visit);
        }
        for rule in &self.call_rules {
            for call in rule.context.calls() {
                visit(call.procedure().artifact());
            }
        }
        for rule in &self.local_rules {
            visit(rule.point.procedure().artifact());
        }
        for rule in &self.call_rules {
            visit(rule.call.procedure().artifact());
            visit(rule.callee.artifact());
        }
        for profile in &self.fallback_profiles {
            visit(profile.call.procedure().artifact());
        }
        for model in &self.curated_call_models {
            visit(model.call.procedure().artifact());
        }
        for binding in &self.summary_location_bindings {
            visit(binding.call.procedure().artifact());
        }
        let mut selected_artifacts = None;
        for (context, _) in &self.snapshot_selection_domains {
            for call in context.calls() {
                visit(call.procedure().artifact());
            }
        }
        for source in &self.sources {
            visit(source.spec.point().procedure().artifact());
            if let Some(entry) = source.spec.selected_entry() {
                entry.retained_artifacts(selected_artifacts.get_or_insert_with(
                    crate::analyzer::semantic::service::ArtifactRetentionCensus::default,
                ));
            }
        }
        if let Some(mut selected_artifacts) = selected_artifacts {
            selected_artifacts.for_each_artifact(&mut visit);
        }
        for sink in &self.sinks {
            visit(sink.spec.point().procedure().artifact());
        }
        for kill in &self.edge_kills {
            visit(kill.point.procedure().artifact());
            kill.carrier.for_each_retained_artifact(&mut visit);
        }
        for cause in &self.incomplete_causes {
            visit(cause.procedure().artifact());
            if let ValueFlowIncompleteCause::CallResolution { call, .. }
            | ValueFlowIncompleteCause::CallBinding { call, .. }
            | ValueFlowIncompleteCause::CallBindingCoverage { call, .. } = cause
            {
                visit(call.procedure().artifact());
            }
        }
    }

    /// Visit every semantic artifact identity retained by this plan.
    pub fn for_each_retained_artifact_key(&self, mut visit: impl FnMut(&SemanticArtifactKey)) {
        self.for_each_retained_artifact(|artifact| visit(artifact.key()));
    }

    /// Deep owned payload beneath this inline plan. All shared provenance
    /// and selected products use the caller's same bounded owner registry.
    pub(crate) fn retained_heap(
        &self,
        heap: &mut crate::analyzer::store::cache_budget::RetainedHeap,
    ) {
        use crate::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        heap.owned_slice(self.curated_call_models.as_ref());
        heap.owned_slice(self.carriers.as_ref());
        heap.owned_slice(self.carrier_keys.as_ref());
        heap.owned_slice(self.interference_shared_carriers.as_ref());
        heap.owned_slice(self.local_rules.as_ref());
        heap.owned_slice(self.call_rules.as_ref());
        heap.owned_slice(self.fallback_profiles.as_ref());
        heap.owned_slice(self.summary_location_bindings.as_ref());
        heap.owned_slice(self.sources.as_ref());
        heap.owned_slice(self.source_key_order.as_ref());
        heap.owned_slice(self.sinks.as_ref());
        heap.owned_slice(self.source_lists.as_ref());
        heap.owned_slice(self.edge_kills.as_ref());
        heap.owned_slice(self.snapshot_procedures.as_ref());
        heap.owned_slice(self.snapshot_selection_domains.as_ref());
        heap.owned_slice(self.binding_pairs.as_ref());
        heap.owned_slice(self.resolved_external_calls.as_ref());
        heap.owned_slice(self.collection_cell_calls.as_ref());
        heap.owned_slice(self.payload_calls.as_ref());
        heap.owned_slice(self.payload_projections.as_ref());
        heap.owned_slice(self.snapshot_discoveries.as_ref());
        heap.owned_slice(self.incomplete_causes.as_ref());
        heap.owned_slice(self.incomplete_binding_calls.as_ref());
        heap.owned_slice(self.infeasible_points.as_ref());
        heap.arc(&self.owner, |_, _| {});
        heap.map(&self.carrier_ids);
        heap.add(self.external_summaries.retained_heap_bytes());
        heap.add(self.local_rule_point_index.retained_heap_bytes());
        heap.add(self.call_rule_reverse_index.retained_heap_bytes());
        self.snapshot_completeness.retained_heap(heap);
        self.call_binding_index.retained_heap(heap);
        heap.add(self.fallback_locations.retained_heap_bytes());
        heap.add(self.source_index.retained_heap_bytes());
        heap.add(self.sink_index.retained_heap_bytes());
        heap.add(self.edge_kill_index.retained_heap_bytes());
        for model in &self.curated_call_models {
            heap.add(model.model.retained_heap_bytes());
        }
        for rule in &self.local_rules {
            heap.add(rule.proof.retained_heap_bytes());
            heap.add(rule.completeness.retained_heap_bytes());
        }
        for rule in &self.call_rules {
            heap.add(rule.proof.retained_heap_bytes());
            heap.add(rule.completeness.retained_heap_bytes());
        }
        for profile in &self.fallback_profiles {
            heap.owned_slice(profile.inputs.as_ref());
            heap.owned_slice(profile.reachable_components.as_ref());
        }
        for list in &self.source_lists {
            heap.owned_slice(list.as_ref());
        }
        for (_, points) in &self.infeasible_points {
            heap.owned_slice(points.as_ref());
        }
        for discovery in &self.snapshot_discoveries {
            if let SnapshotDiscovery::Refinable { calls } = discovery {
                heap.owned_slice(calls.as_ref());
            }
        }
        for (_, path) in &self.payload_calls {
            heap.owned_slice(path.as_ref());
            for step in path.iter() {
                match step {
                    crate::analyzer::semantic::PatternProjectionStep::Named(name) => {
                        heap.owned_slice(name.as_bytes())
                    }
                    crate::analyzer::semantic::PatternProjectionStep::Variant { declaration } => {
                        heap.owned_slice(declaration.as_bytes())
                    }
                    _ => {}
                }
            }
        }
        for source in &self.sources {
            heap.owned_slice(source.spec.dispatch_obligations());
            heap.add(source.spec.proof().retained_heap_bytes());
            heap.add(source.spec.completeness().retained_heap_bytes());
            if let Some(entry) = source.spec.selected_entry() {
                entry.retained_heap(heap);
            }
        }
        for sink in &self.sinks {
            heap.owned_slice(sink.spec.dispatch_obligations());
            heap.add(sink.spec.proof().retained_heap_bytes());
            heap.add(sink.spec.completeness().retained_heap_bytes());
        }
        for kill in &self.edge_kills {
            heap.add(
                kill.labels
                    .as_ref()
                    .map_or(0, TaintClassSet::retained_heap_bytes),
            );
        }
        let mut census = RetainedArtifactWalker::new(heap);
        self.retained_artifacts(&mut census);
        for key in &self.carrier_keys {
            key.retained_allocations(&mut census);
        }
        for carrier in self.carrier_ids.keys() {
            carrier.retained_artifacts(&mut census);
        }
        for source in &self.sources {
            census.locator(source.spec.key().site());
            source.spec.carrier().retained_artifacts(&mut census);
            for call in source.spec.dispatch_obligations() {
                census.procedure(call.procedure());
            }
        }
        for sink in &self.sinks {
            census.locator(sink.spec.key().site());
            sink.spec.carrier().retained_artifacts(&mut census);
            for call in sink.spec.dispatch_obligations() {
                census.procedure(call.procedure());
            }
        }
        census.finish();
    }

    pub(crate) fn retained_artifacts(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.procedure(&self.root);
        for procedure in &self.snapshot_procedures {
            census.procedure(procedure);
        }
        for (call, callee) in &self.binding_pairs {
            census.procedure(call.procedure());
            census.procedure(callee);
        }
        for call in self
            .resolved_external_calls
            .iter()
            .chain(&self.incomplete_binding_calls)
            .chain(&self.collection_cell_calls)
            // Index keys clone authoritative call handles. The artifact walker
            // deduplicates their shared allocation pins with the input arrays.
            .chain(self.call_binding_index.by_call.keys())
        {
            census.procedure(call.procedure());
        }
        for (call, _) in &self.payload_calls {
            census.procedure(call.procedure());
        }
        for (procedure, _) in &self.payload_projections {
            census.procedure(procedure);
        }
        for carrier in &self.carriers {
            carrier.retained_artifacts(census);
        }
        for rule in &self.local_rules {
            census.procedure(rule.point.procedure());
        }
        for rule in &self.call_rules {
            census.context(&rule.context);
            census.procedure(rule.call.procedure());
            census.procedure(&rule.callee);
        }
        for (procedure, _) in &self.infeasible_points {
            census.procedure(procedure);
        }
        for (context, _) in &self.snapshot_selection_domains {
            census.context(context);
        }
        for profile in &self.fallback_profiles {
            census.procedure(profile.call.procedure());
        }
        for model in &self.curated_call_models {
            census.procedure(model.call.procedure());
        }
        for binding in &self.summary_location_bindings {
            census.procedure(binding.call.procedure());
        }
        for source in &self.sources {
            census.procedure(source.spec.point().procedure());
        }
        for sink in &self.sinks {
            census.procedure(sink.spec.point().procedure());
        }
        for kill in &self.edge_kills {
            census.procedure(kill.point.procedure());
            kill.carrier.retained_artifacts(census);
        }
        for discovery in &self.snapshot_discoveries {
            match discovery {
                SnapshotDiscovery::Refinable { calls } => {
                    for call in calls {
                        census.procedure(call.procedure());
                    }
                }
                SnapshotDiscovery::Incomplete {
                    gap: Some((gap, _)),
                } => census.procedure(gap.procedure()),
                _ => {}
            }
        }
        for cause in &self.incomplete_causes {
            census.procedure(cause.procedure());
            if let ValueFlowIncompleteCause::CallBinding { callee, .. }
            | ValueFlowIncompleteCause::CallBindingCoverage { callee, .. } = cause
            {
                census.procedure(callee);
            }
        }
    }

    /// Registry metadata includes plan-owned snapshot domains. Selected source
    /// payloads carry their own leases and are not charged again here.
    pub fn retained_registration_bytes(&self) -> usize {
        self.retained_exclusive_bytes()
    }

    /// All selected products must belong to this same retention authority.
    /// Ordinary plans do not impose a selected-source scope requirement.
    pub fn retention_scope_matches(&self, scope_id: u64) -> bool {
        self.sources.iter().all(|source| {
            source
                .spec
                .selected_entry()
                .is_none_or(|entry| entry.scope_id() == scope_id)
        })
    }

    /// Conservative retained size of plan-owned metadata, excluding semantic
    /// artifact allocations which host registries account separately.
    pub fn retained_bytes(&self) -> usize {
        self.retained_registration_bytes()
    }

    fn retained_exclusive_bytes(&self) -> usize {
        let carrier_key_bytes = self
            .carrier_keys
            .iter()
            .map(ValueFlowCarrierKey::retained_bytes)
            .fold(0usize, usize::saturating_add);
        let local_rule_heap = self.local_rules.iter().fold(0usize, |total, rule| {
            total
                .saturating_add(rule.proof.retained_heap_bytes())
                .saturating_add(rule.completeness.retained_heap_bytes())
        });
        let call_rule_heap = self.call_rules.iter().fold(0usize, |total, rule| {
            total
                .saturating_add(size_of_val(rule.context.calls()))
                .saturating_add(rule.proof.retained_heap_bytes())
                .saturating_add(rule.completeness.retained_heap_bytes())
        });
        let source_heap = self.sources.iter().fold(0usize, |total, source| {
            total
                .saturating_add(source.spec.key().retained_bytes())
                .saturating_add(size_of_val(source.spec.dispatch_obligations()))
                .saturating_add(self.carrier_keys[source.carrier.index()].retained_bytes())
                .saturating_add(source.spec.proof().retained_heap_bytes())
                .saturating_add(source.spec.completeness().retained_heap_bytes())
        });
        let sink_heap = self.sinks.iter().fold(0usize, |total, sink| {
            total
                .saturating_add(sink.spec.key().retained_bytes())
                .saturating_add(size_of_val(sink.spec.dispatch_obligations()))
                .saturating_add(self.carrier_keys[sink.carrier.index()].retained_bytes())
                .saturating_add(sink.spec.proof().retained_heap_bytes())
                .saturating_add(sink.spec.completeness().retained_heap_bytes())
        });
        let edge_kill_heap = self.edge_kills.iter().fold(0usize, |total, kill| {
            total
                .saturating_add(
                    kill.carrier
                        .stable_key()
                        .map_or(0, |key| key.retained_bytes()),
                )
                .saturating_add(
                    kill.labels
                        .as_ref()
                        .map_or(0, TaintClassSet::retained_heap_bytes),
                )
        });

        std::mem::size_of::<Self>()
            .saturating_add(self.external_summaries.retained_heap_bytes())
            .saturating_add(size_of_val(self.curated_call_models.as_ref()))
            .saturating_add(
                self.curated_call_models
                    .iter()
                    .map(|model| model.model.retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.interference_shared_carriers.as_ref()))
            .saturating_add(size_of_val(self.carriers.as_ref()))
            // Locations own an access path in addition to the carrier enum.
            // Its stable key is a conservative structural estimate of that path.
            .saturating_add(carrier_key_bytes)
            .saturating_add(size_of_val(self.carrier_keys.as_ref()))
            .saturating_add(carrier_key_bytes)
            .saturating_add(
                self.carrier_ids
                    .capacity()
                    .saturating_mul(
                        std::mem::size_of::<(ValueFlowCarrier, ValueFlowCarrierId)>()
                            .saturating_add(1),
                    )
                    // The map clones every carrier; charge the structural keys
                    // again to conservatively cover cloned locations.
                    .saturating_add(carrier_key_bytes),
            )
            .saturating_add(size_of_val(self.local_rules.as_ref()))
            .saturating_add(local_rule_heap)
            .saturating_add(self.local_rule_point_index.retained_heap_bytes())
            .saturating_add(size_of_val(self.call_rules.as_ref()))
            .saturating_add(call_rule_heap)
            .saturating_add(self.call_rule_reverse_index.retained_heap_bytes())
            .saturating_add(self.snapshot_completeness.retained_heap_bytes())
            .saturating_add(self.call_binding_index.retained_heap_bytes())
            .saturating_add(size_of_val(self.fallback_profiles.as_ref()))
            .saturating_add(
                self.fallback_profiles
                    .iter()
                    .map(|profile| {
                        size_of_val(profile.inputs.as_ref())
                            .saturating_add(size_of_val(profile.reachable_components.as_ref()))
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(self.fallback_locations.retained_heap_bytes())
            .saturating_add(size_of_val(self.summary_location_bindings.as_ref()))
            .saturating_add(size_of_val(self.sources.as_ref()))
            .saturating_add(size_of_val(self.source_key_order.as_ref()))
            .saturating_add(self.source_index.retained_heap_bytes())
            .saturating_add(source_heap)
            .saturating_add(size_of_val(self.sinks.as_ref()))
            .saturating_add(self.sink_index.retained_heap_bytes())
            .saturating_add(sink_heap)
            .saturating_add(size_of_val(self.source_lists.as_ref()))
            .saturating_add(
                self.source_lists
                    .iter()
                    .map(|list| size_of_val(list.as_ref()))
                    .sum::<usize>(),
            )
            .saturating_add(size_of_val(self.edge_kills.as_ref()))
            .saturating_add(edge_kill_heap)
            .saturating_add(self.edge_kill_index.retained_heap_bytes())
            .saturating_add(size_of_val(self.snapshot_procedures.as_ref()))
            .saturating_add(size_of_val(self.incomplete_causes.as_ref()))
            .saturating_add(size_of_val(self.snapshot_selection_domains.as_ref()))
            .saturating_add(
                self.snapshot_selection_domains
                    .iter()
                    .map(|(context, _)| size_of_val(context.calls()))
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.binding_pairs.as_ref()))
            .saturating_add(size_of_val(self.resolved_external_calls.as_ref()))
            .saturating_add(size_of_val(self.collection_cell_calls.as_ref()))
            .saturating_add(size_of_val(self.payload_projections.as_ref()))
            .saturating_add(size_of_val(self.payload_calls.as_ref()))
            .saturating_add(
                self.payload_calls
                    .iter()
                    .map(|(_, path)| {
                        size_of_val(path.as_ref()).saturating_add(
                            path.iter()
                                .map(|step| match step {
                                    crate::analyzer::semantic::PatternProjectionStep::Named(
                                        name,
                                    ) => name.len(),
                                    crate::analyzer::semantic::PatternProjectionStep::Variant {
                                        declaration,
                                    } => declaration.len(),
                                    crate::analyzer::semantic::PatternProjectionStep::Tuple(_)
                                    | crate::analyzer::semantic::PatternProjectionStep::Element => {
                                        0
                                    }
                                })
                                .fold(0usize, usize::saturating_add),
                        )
                    })
                    .fold(0usize, usize::saturating_add),
            )
            // Account for the plan-ownership Arc allocation and reference counts.
            .saturating_add(
                std::mem::size_of::<usize>()
                    .saturating_mul(2)
                    .saturating_add(1),
            )
    }

    pub const fn unmodeled_call_behavior(&self) -> UnmodeledCallBehavior {
        self.unmodeled_call_behavior
    }

    /// Install complete external semantic summaries used before the configured
    /// fallback profile. The set owns its content-addressed validity identity,
    /// so changing a model partitions value-flow and downstream taint caches.
    pub fn with_external_summaries(
        mut self,
        summaries: ExternalSemanticSummarySet,
    ) -> Result<Self, ValueFlowPlanError> {
        validate_external_summaries(&summaries, &self.root, self.unmodeled_call_behavior)?;
        if has_endpoint_projections(&summaries) {
            return Err(ValueFlowPlanError::ProjectedSummaryRequiresAdmission);
        }
        self.endpoint_projections = false;
        self.external_summaries = summaries;
        Ok(self)
    }

    pub const fn external_summaries(&self) -> &ExternalSemanticSummarySet {
        &self.external_summaries
    }

    /// Install selector-bound curated models, merging with any models already
    /// installed (external-model and persistence-store declarations each
    /// contribute their own). Exactly one model may own a call site -- two
    /// declarations claiming one call, within or across categories, are a
    /// duplicate -- and exact target summaries are still selected first
    /// during transfer.
    pub fn with_curated_call_models(
        mut self,
        mut models: Vec<ValueFlowCuratedCallModel>,
    ) -> Result<Self, ValueFlowPlanError> {
        let mount = self.root.artifact().key().mount();
        for model in &models {
            validate_mount(model.call.procedure(), mount)?;
            if model
                .call
                .procedure()
                .semantics()
                .call_site(model.call.id())
                .is_none()
            {
                return Err(ValueFlowPlanError::StaleCallModel);
            }
        }
        models.extend(self.curated_call_models.iter().cloned());
        models.sort_by(|left, right| compare_calls(&left.call, &right.call));
        if models.windows(2).any(|pair| pair[0].call == pair[1].call) {
            return Err(ValueFlowPlanError::DuplicateCallModel);
        }
        self.curated_call_models = models.into_boxed_slice();
        Ok(self)
    }

    /// Bind the stable heap/capture ports referenced by exact or curated
    /// models. The carriers must already belong to the demand-driven plan.
    pub fn with_summary_location_bindings(
        mut self,
        mut bindings: Vec<ValueFlowSummaryLocationBinding>,
    ) -> Result<Self, ValueFlowPlanError> {
        if bindings.len() > MAX_SUMMARY_BOUNDARY_BINDINGS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let mount = self.root.artifact().key().mount();
        for binding in &bindings {
            validate_mount(binding.call.procedure(), mount)?;
            if !matches!(binding.port, SummaryPort::Capture(_) | SummaryPort::Heap(_)) {
                return Err(ValueFlowPlanError::InvalidSummaryLocationPort);
            }
        }
        bindings.sort_by(|left, right| {
            compare_calls(&left.call, &right.call).then_with(|| left.port.cmp(&right.port))
        });
        if bindings
            .windows(2)
            .any(|pair| pair[0].call == pair[1].call && pair[0].port == pair[1].port)
        {
            return Err(ValueFlowPlanError::DuplicateSummaryLocationBinding);
        }
        // Preserve internal unavailable-receiver markers while replacing the
        // caller-supplied heap/capture bindings, as this setter always did.
        let mut bound = self
            .summary_location_bindings
            .iter()
            .filter(|binding| binding.port == SummaryPort::Receiver)
            .cloned()
            .collect::<Vec<_>>();
        for binding in bindings {
            bound.push(BoundSummaryLocationBinding {
                call: binding.call,
                port: binding.port,
                carrier: Some(
                    self.carrier_id(&binding.carrier)
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                ),
            });
        }
        if bound.len() > MAX_SUMMARY_BOUNDARY_BINDINGS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        bound.sort_by(|left, right| {
            compare_calls(&left.call, &right.call).then_with(|| left.port.cmp(&right.port))
        });
        if bound
            .windows(2)
            .any(|pair| pair[0].call == pair[1].call && pair[0].port == pair[1].port)
        {
            return Err(ValueFlowPlanError::DuplicateSummaryLocationBinding);
        }
        self.summary_location_bindings = bound.into_boxed_slice();
        Ok(self)
    }

    /// Keep every returned closure's captured environment connected across the
    /// call that returned it.
    ///
    /// A producing call that returned a callable handed the caller the exact
    /// closure whose environment slots the same procedure bound at the
    /// closure's creation. Those slots therefore stay live across the
    /// producing call's normal return, and this method adds one identity rule
    /// per slot on that return edge: the closure's capture port is re-emitted
    /// when the producing call returns, so a later invocation of the returned
    /// value observes the same closed-over storage it would observe if the
    /// closure had been created in the caller. The rule carries proven
    /// complete evidence, because it does not claim new reachability -- it
    /// keeps the closure's own environment stable across a boundary the
    /// callable itself crossed.
    ///
    /// A row whose closure's capture port the plan did not retain contributes
    /// no rule: the plan holds no carrier for that slot, so there is no fact to
    /// transport across the return edge.
    pub fn with_returned_callable_captures(
        mut self,
        mut rows: Vec<ValueFlowReturnedCallable>,
    ) -> Result<Self, ValueFlowPlanError> {
        let mount = self.root.artifact().key().mount();
        for row in &rows {
            validate_mount(row.producer.procedure(), mount)?;
            if row
                .producer
                .procedure()
                .semantics()
                .call_site(row.producer.id())
                .is_none()
            {
                return Err(ValueFlowPlanError::StaleReturnedCallable);
            }
        }
        rows.sort_by(|left, right| {
            compare_calls(&left.producer, &right.producer)
                .then_with(|| compare_procedures(&left.producer_callee, &right.producer_callee))
                .then_with(|| compare_procedures(&left.closure, &right.closure))
                .then_with(|| left.captures.cmp(&right.captures))
        });
        rows.dedup();
        let mut bound = Vec::new();
        for row in rows {
            for slot in row.captures.iter() {
                let port = ProcedurePortHandle::capture(row.closure.clone(), *slot)
                    .expect("a returned closure names its own capture slots");
                let carrier = ValueFlowCarrier::Port(port);
                let Some(id) = self.carrier_id_for_key(&carrier.stable_key()?) else {
                    continue;
                };
                bound.push((row.producer.clone(), row.producer_callee.clone(), id));
            }
        }
        if self.call_rules.len().saturating_add(bound.len()) > MAX_VALUE_FLOW_RELATIONS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let mut rules = self.call_rules.into_vec();
        rules.extend(
            bound
                .into_iter()
                .map(|(call, callee, carrier)| CallFlowRule {
                    context: OracleCallContext::empty(),
                    call,
                    callee,
                    kind: CallFlowRuleKind::NormalReturn,
                    transfer: None,
                    source: carrier,
                    target: carrier,
                    proof: ProofStatus::Proven,
                    completeness: EvidenceCompleteness::Complete,
                }),
        );
        rules.sort_by(compare_call_rules);
        merge_duplicate_call_rules(&mut rules);
        self.call_rule_reverse_index = build_call_rule_reverse_index(&rules);
        self.call_rules = rules.into_boxed_slice();
        Ok(self)
    }

    /// Inject policy-authored point-local relations between carriers that the
    /// analyzer has already mounted in this plan.
    ///
    /// The exact relation is retained in propagation and reusable-summary
    /// identity. Evidence quality belongs to the rule, so a partial selector
    /// can carry a may-flow but cannot make that path or a clean result
    /// conclusive.
    pub fn with_local_rules(
        mut self,
        rules: Vec<ValueFlowLocalRuleSpec>,
    ) -> Result<Self, ValueFlowPlanError> {
        if self.local_rules.len().saturating_add(rules.len()) > MAX_VALUE_FLOW_RELATIONS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let mount = self.root.artifact().key().mount();
        let mut bound = Vec::with_capacity(rules.len());
        for rule in rules {
            validate_event(&rule.point, &rule.source, mount)?;
            validate_event(&rule.point, &rule.target, mount)?;
            bound.push(LocalFlowRule {
                point: rule.point,
                event_index: u32::MAX,
                kind: ValueFlowRelationKind::LanguageDefined,
                transfer: None,
                source: self
                    .carrier_id(&rule.source)
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                target: self
                    .carrier_id(&rule.target)
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                proof: rule.proof,
                completeness: rule.completeness,
                policy_local: true,
                strong_update: false,
                direct_cell_overwrite: false,
                joins_same_event_alternative: false,
            });
        }
        bound.sort_by(compare_local_rules);
        if bound.windows(2).any(|pair| {
            pair[0].point == pair[1].point
                && pair[0].source == pair[1].source
                && pair[0].target == pair[1].target
        }) {
            return Err(ValueFlowPlanError::DuplicateLocalRule);
        }
        let mut incomplete_causes = self.incomplete_causes.into_vec();
        for rule in &bound {
            let evidence_complete = matches!(rule.proof, ProofStatus::Proven)
                && matches!(rule.completeness, EvidenceCompleteness::Complete);
            if !evidence_complete {
                let cause = ValueFlowIncompleteCause::LocalRuleEvidence {
                    point: rule.point.clone(),
                };
                self.first_incomplete_cause
                    .get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            self.non_snapshot_discovery_complete &= evidence_complete;
            self.discovery_complete &= evidence_complete;
            self.structural_discovery_complete &= evidence_complete;
        }
        self.incomplete_causes = canonical_incomplete_causes(incomplete_causes);
        let mut local_rules = self.local_rules.into_vec();
        local_rules.extend(bound);
        local_rules.sort_by(compare_local_rules);
        mark_same_event_joins(&mut local_rules);
        let carrier_components = build_carrier_components(self.carriers.len(), &local_rules);
        self.fallback_locations =
            build_fallback_location_index(&self.carriers, &self.carrier_ids, &carrier_components);
        self.fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&self.root)
                .chain(self.snapshot_procedures.iter())
                .collect::<Vec<_>>(),
            &self.carrier_ids,
            &carrier_components,
        )
        .into_boxed_slice();
        self.local_rule_point_index = build_local_rule_point_index(&local_rules);
        self.local_rules = local_rules.into_boxed_slice();
        Ok(self)
    }

    pub fn carriers(&self) -> &[ValueFlowCarrier] {
        &self.carriers
    }

    pub fn carrier(&self, id: ValueFlowCarrierId) -> Option<&ValueFlowCarrier> {
        self.carriers.get(id.index())
    }

    pub fn carrier_key(&self, id: ValueFlowCarrierId) -> Option<&ValueFlowCarrierKey> {
        self.carrier_keys.get(id.index())
    }

    /// Stable keys in the same dense-ID order as [`Self::carriers`].
    pub(crate) fn carrier_keys(&self) -> &[ValueFlowCarrierKey] {
        &self.carrier_keys
    }

    /// Stable carriers that an interprocedural call can seed at this callee's
    /// summary entry. These are usually formal ports, but an exact structured
    /// call binding can also seed a callee location projected from the caller.
    /// Root summaries begin with Zero and need no carrier row.
    pub(crate) fn summary_entry_carriers_by_procedure(
        &self,
    ) -> HashMap<ProcedureHandle, Box<[ValueFlowCarrierKey]>> {
        let mut by_procedure = HashMap::<ProcedureHandle, Vec<ValueFlowCarrierKey>>::default();
        for rule in self
            .call_rules
            .iter()
            .filter(|rule| rule.kind == CallFlowRuleKind::Call)
        {
            by_procedure
                .entry(rule.callee.clone())
                .or_default()
                .push(self.carrier_keys[rule.target.index()].clone());
        }
        by_procedure
            .into_iter()
            .map(|(procedure, mut carriers)| {
                carriers.sort_unstable();
                carriers.dedup();
                (procedure, carriers.into_boxed_slice())
            })
            .collect()
    }

    pub(crate) fn carrier_id_for_key(
        &self,
        key: &ValueFlowCarrierKey,
    ) -> Option<ValueFlowCarrierId> {
        self.carrier_keys
            .binary_search(key)
            .ok()
            .and_then(|index| ValueFlowCarrierId::try_from_index(index).ok())
    }

    pub(crate) fn sink_id_for_key(
        &self,
        key: &super::ValueFlowEventKey,
    ) -> Option<ValueFlowSinkId> {
        event_key_index(&self.sinks, key, |sink| sink.spec.key()).map(|index| self.sinks[index].id)
    }

    pub(crate) fn source_id_for_key(
        &self,
        key: &super::ValueFlowEventKey,
    ) -> Option<ValueFlowSourceId> {
        self.source_key_order
            .binary_search_by(|id| self.sources[id.index()].spec.key().cmp(key))
            .ok()
            .map(|index| self.source_key_order[index])
    }

    /// Stable identity of propagation, including selected admission content.
    /// Ordinary unselected source/sink demand stays excluded so compatible
    /// clients can union those observations.
    pub fn propagation_semantics_digest(&self) -> StableDigest {
        let mut input = CanonicalInput::default();
        StablePropagationInput(self).write_stable_input(&mut input);
        stable_digest(b"bifrost-value-flow-propagation-semantics-v13", |digest| {
            digest.push(&input.0);
        })
    }

    pub(crate) fn has_same_propagation_semantics(&self, other: &Self) -> bool {
        self.canonical_propagation_input() == other.canonical_propagation_input()
    }

    fn canonical_propagation_input(&self) -> CanonicalInput {
        let mut input = CanonicalInput::default();
        StablePropagationInput(self).write_stable_input(&mut input);
        input
    }

    /// Canonical point content for stable taint binding descriptors.
    pub(crate) fn stable_program_point_digest(point: &ProgramPointHandle) -> StableDigest {
        stable_point_digest(point)
    }

    /// Runtime owner isolation remains separate from the stable semantic ID.
    /// These handle comparisons protect executable artifacts and retained rows.
    pub(crate) fn has_same_executable_owners(&self, other: &Self) -> bool {
        same_propagation_configuration(self, other)
            && same_local_rules(self, other)
            && same_call_rules(self, other)
            && same_summary_location_bindings(self, other)
            && same_conditional_source_specs(self, other)
            && self.resolved_external_calls == other.resolved_external_calls
            && self.collection_cell_calls == other.collection_cell_calls
            && self.payload_calls == other.payload_calls
            && self.payload_projections == other.payload_projections
    }

    /// Compare immutable inputs through stable source keys. A caller may keep
    /// the old plan and its matching facts on equality; it must never interpret
    /// an old source ID through the rebuilt plan's coordinates.
    pub(crate) fn has_same_inputs(&self, other: &Self) -> bool {
        same_plan_structure(self, other) && same_keyed_source_specs(self, other)
    }

    pub(crate) fn has_same_non_source_inputs(&self, other: &Self) -> bool {
        same_plan_structure(self, other)
    }

    pub(crate) fn has_same_source_input(
        &self,
        source: ValueFlowSourceId,
        other: &Self,
        other_source: ValueFlowSourceId,
    ) -> bool {
        same_source_spec(
            self,
            &self.sources[source.index()].spec,
            other,
            &other.sources[other_source.index()].spec,
        )
    }

    /// Rebind source observations and source-selective edge kills after a
    /// refinement pass. Retained snapshots, call bindings, sinks, models, and
    /// call behavior remain the same; only demand observations and their
    /// source IDs are replaced. Reassigning every carrier through the stable
    /// key index keeps IDs valid when refinement introduces a new carrier.
    pub(crate) fn with_replaced_sources_and_edge_kills(
        &self,
        sources: ValueFlowSources,
        mut edge_kills: Vec<ValueFlowEdgeKillSpec>,
        uncertain_field_stores: &HashSet<(ProgramPointHandle, u32)>,
        descriptor_field_stores: &HashSet<(ProgramPointHandle, u32)>,
    ) -> Result<Self, ValueFlowPlanError> {
        let ValueFlowSources {
            specs: sources,
            lists: source_lists,
        } = sources;
        if sources.len() > MAX_VALUE_FLOW_SOURCES {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        if duplicate_source_keys(&sources) {
            return Err(ValueFlowPlanError::DuplicateEventKey);
        }

        let mount = self.root.artifact().key().mount();
        let mut source_events = sources.iter().collect::<Vec<_>>();
        source_events.sort_unstable_by(|left, right| left.key().cmp(right.key()));
        for source in source_events {
            validate_event(source.point(), source.carrier(), mount)?;
        }

        validate_source_lists(&sources, &edge_kills, &source_lists)?;
        edge_kills.sort_by(|left, right| compare_edge_kills(left, right, &sources, &source_lists));
        edge_kills.dedup();
        for kill in &edge_kills {
            validate_event(&kill.point, &kill.carrier, mount)?;
            let edge_exists = kill
                .point
                .procedure()
                .semantics()
                .successor_edges(kill.point.id())
                .any(|(_, edge)| edge.target_point == kill.target && edge.kind == kill.kind);
            if !edge_exists {
                return Err(ValueFlowPlanError::InvalidEdgeKill);
            }
        }

        let mut carrier_candidates = self.carriers.to_vec();
        carrier_candidates.extend(sources.iter().map(|source| source.carrier().clone()));
        carrier_candidates.extend(edge_kills.iter().map(|kill| kill.carrier.clone()));
        let CarrierIndex {
            carriers,
            carrier_keys,
            carrier_ids,
        } = assign_carrier_ids(carrier_candidates, MAX_VALUE_FLOW_CARRIERS)?;
        let remap = |id: ValueFlowCarrierId| {
            carrier_ids
                .get(&self.carriers[id.index()])
                .copied()
                .ok_or(ValueFlowPlanError::MissingCarrier)
        };

        let mut local_rules = self.local_rules.to_vec();
        local_rules.retain(|rule| {
            rule.kind != ValueFlowRelationKind::MemoryStore
                || !descriptor_field_stores.contains(&(rule.point.clone(), rule.event_index))
        });
        for rule in &mut local_rules {
            if rule.kind == ValueFlowRelationKind::MemoryStore
                && uncertain_field_stores.contains(&(rule.point.clone(), rule.event_index))
            {
                rule.proof =
                    ProofStatus::Unproven("field store receiver class set is incomplete".into());
                rule.completeness = EvidenceCompleteness::Partial(
                    "field store may be intercepted by a descriptor".into(),
                );
                rule.strong_update = false;
            }
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        // Dropping descriptor field stores can remove the rule that carried a
        // group's kill.
        mark_same_event_joins(&mut local_rules);
        let mut call_rules = self.call_rules.to_vec();
        for rule in &mut call_rules {
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        let mut summary_location_bindings = self.summary_location_bindings.to_vec();
        for binding in &mut summary_location_bindings {
            binding.carrier = binding.carrier.map(remap).transpose()?;
        }

        let edge_kill_index = build_edge_kill_index(&edge_kills, &carrier_ids)?;
        let bound_sources = sources
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                Ok(BoundValueFlowSource {
                    id: ValueFlowSourceId::try_from_index(index)
                        .map_err(|_| ValueFlowPlanError::SourceIdOverflow)?,
                    carrier: *carrier_ids
                        .get(spec.carrier())
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                    activation_triggers: spec.activation_triggers(),
                    spec,
                })
            })
            .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;
        let mut bound_sinks = self.sinks.to_vec();
        for sink in &mut bound_sinks {
            sink.carrier = remap(sink.carrier)?;
        }

        let carrier_components = build_carrier_components(carriers.len(), &local_rules);
        let fallback_locations =
            build_fallback_location_index(&carriers, &carrier_ids, &carrier_components);
        let fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&self.root)
                .chain(self.snapshot_procedures.iter())
                .collect::<Vec<_>>(),
            &carrier_ids,
            &carrier_components,
        );
        let local_rule_point_index = build_local_rule_point_index(&local_rules);
        let call_rule_reverse_index = build_call_rule_reverse_index(&call_rules);
        let source_index = build_observation_index(&bound_sources, |source| ObservationKey {
            point: source.spec.point().clone(),
            phase: source.spec.phase(),
        });
        let sink_index = build_observation_index(&bound_sinks, |sink| ObservationKey {
            point: sink.spec.point().clone(),
            phase: sink.spec.phase(),
        });

        Ok(Self {
            guard_projection_mode: self.guard_projection_mode,
            root: self.root.clone(),
            unmodeled_call_behavior: self.unmodeled_call_behavior,
            endpoint_projections: self.endpoint_projections,
            external_summaries: self.external_summaries.clone(),
            curated_call_models: self.curated_call_models.clone(),
            interference_shared_carriers: interference_shared_carriers(&carriers),
            carriers: carriers.into_boxed_slice(),
            carrier_keys: carrier_keys.into_boxed_slice(),
            carrier_ids,
            local_rules: local_rules.into_boxed_slice(),
            local_rule_point_index,
            call_rules: call_rules.into_boxed_slice(),
            contextual_bindings: self.contextual_bindings,
            call_rule_reverse_index,
            fallback_profiles: fallback_profiles.into_boxed_slice(),
            fallback_locations,
            summary_location_bindings: summary_location_bindings.into_boxed_slice(),
            source_key_order: source_key_order(&bound_sources),
            sources: bound_sources.into_boxed_slice(),
            source_index,
            sinks: bound_sinks.into_boxed_slice(),
            sink_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            infeasible_points: self.infeasible_points.clone(),
            snapshot_procedures: self.snapshot_procedures.clone(),
            binding_pairs: self.binding_pairs.clone(),
            call_binding_index: CallBindingIndex::new(
                &self.binding_pairs,
                &self.incomplete_binding_calls,
            ),
            resolved_external_calls: self.resolved_external_calls.clone(),
            collection_cell_calls: self.collection_cell_calls.clone(),
            payload_calls: self.payload_calls.clone(),
            payload_projections: self.payload_projections.clone(),
            discovery_status: self.discovery_status,
            first_incomplete_cause: self.first_incomplete_cause.clone(),
            incomplete_causes: self.incomplete_causes.clone(),
            snapshot_discoveries: self.snapshot_discoveries.clone(),
            snapshot_completeness: SnapshotCompletenessIndex::new(
                &self.snapshot_procedures,
                &self.snapshot_discoveries,
            ),
            snapshot_selection_domains: self.snapshot_selection_domains.clone(),
            non_snapshot_discovery_complete: self.non_snapshot_discovery_complete,
            endpoint_discovery_complete: self.endpoint_discovery_complete,
            incomplete_binding_calls: self.incomplete_binding_calls.clone(),
            ambiguous_dispatch: self.ambiguous_dispatch,
            discovery_complete: self.discovery_complete,
            structural_discovery_complete: self.structural_discovery_complete,
            owner: Arc::new(()),
        })
    }

    fn same_snapshot_selection_domain(&self, other: &Self) -> bool {
        self.snapshot_procedures == other.snapshot_procedures
            && self.snapshot_selection_domains == other.snapshot_selection_domains
            && self.snapshot_discoveries == other.snapshot_discoveries
    }

    /// Partition already propagation-checked plans by actual snapshot domain
    /// and exact overlapping observations. First-compatible placement is stable
    /// in caller order. Each group's maps retain every member's observations;
    /// compatibility with the first member alone is not transitive.
    pub(crate) fn partition_observation_compatibility(plans: &[&Self]) -> Vec<Vec<usize>> {
        struct Group<'a> {
            members: Vec<usize>,
            sources: HashMap<&'a ValueFlowEventKey, (&'a ValueFlowPlan, &'a ValueFlowSourceSpec)>,
            sinks: HashMap<&'a ValueFlowEventKey, &'a ValueFlowSinkSpec>,
        }
        let mut groups: Vec<Group<'_>> = Vec::new();
        for (index, plan) in plans.iter().copied().enumerate() {
            let compatible = groups.iter().position(|group| {
                plans[group.members[0]].same_snapshot_selection_domain(plan)
                    && plan.sources.iter().all(|source| {
                        group
                            .sources
                            .get(source.spec.key())
                            .is_none_or(|(owner, existing)| {
                                same_source_spec(owner, existing, plan, &source.spec)
                            })
                    })
                    && plan.sinks.iter().all(|sink| {
                        group
                            .sinks
                            .get(sink.spec.key())
                            .is_none_or(|existing| **existing == sink.spec)
                    })
            });
            let group = match compatible {
                Some(index) => &mut groups[index],
                None => {
                    groups.push(Group {
                        members: Vec::new(),
                        sources: HashMap::default(),
                        sinks: HashMap::default(),
                    });
                    groups.last_mut().expect("just inserted subgroup")
                }
            };
            group.members.push(index);
            for source in &plan.sources {
                group
                    .sources
                    .entry(source.spec.key())
                    .or_insert((plan, &source.spec));
            }
            for sink in &plan.sinks {
                group.sinks.entry(sink.spec.key()).or_insert(&sink.spec);
            }
        }
        groups.into_iter().map(|group| group.members).collect()
    }

    /// Union endpoint observations from transfer-compatible plans and rebind
    /// their dense carrier/source/sink IDs once. This is the only supported
    /// path for sharing propagation across different policy demand sets.
    pub(crate) fn union_observations(plans: &[&Self]) -> Result<Self, ValueFlowPlanError> {
        let first = plans.first().ok_or(ValueFlowPlanError::MissingCarrier)?;
        if plans.iter().skip(1).any(|plan| {
            !first.has_same_propagation_semantics(plan)
                || !first.has_same_executable_owners(plan)
                || !first.same_snapshot_selection_domain(plan)
        }) {
            return Err(ValueFlowPlanError::IncompatibleObservationUnion);
        }

        let CarrierIndex {
            carriers,
            carrier_keys,
            carrier_ids,
        } = assign_carrier_ids(
            plans
                .iter()
                .flat_map(|plan| plan.carriers.iter().cloned())
                .collect(),
            MAX_VALUE_FLOW_CARRIERS,
        )?;
        let remap = |id: ValueFlowCarrierId| {
            carrier_ids
                .get(&first.carriers[id.index()])
                .copied()
                .ok_or(ValueFlowPlanError::MissingCarrier)
        };
        let mut local_rules = first.local_rules.to_vec();
        for rule in &mut local_rules {
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        let mut call_rules = first.call_rules.to_vec();
        for rule in &mut call_rules {
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        let mut summary_location_bindings = first.summary_location_bindings.to_vec();
        for binding in &mut summary_location_bindings {
            binding.carrier = binding.carrier.map(remap).transpose()?;
        }

        let mut source_origins = plans
            .iter()
            .flat_map(|plan| plan.sources.iter().map(move |source| (*plan, source)))
            .collect::<Vec<_>>();
        source_origins
            .sort_unstable_by(|(_, left), (_, right)| left.spec.key().cmp(right.spec.key()));
        let mut unique: Vec<(&ValueFlowPlan, &BoundValueFlowSource)> = Vec::new();
        for (plan, source) in source_origins {
            if let Some((previous_plan, previous_source)) = unique.last().copied()
                && source.spec.key() == previous_source.spec.key()
            {
                if !same_source_spec(previous_plan, &previous_source.spec, plan, &source.spec) {
                    return Err(ValueFlowPlanError::DuplicateEventKey);
                }
            } else {
                unique.push((plan, source));
            }
        }
        if unique.len() > MAX_VALUE_FLOW_SOURCES {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let ids_by_key = unique
            .iter()
            .enumerate()
            .map(|(index, (_, source))| {
                (
                    source.spec.key(),
                    ValueFlowSourceId::try_from_index(index).expect("source ID fits u32"),
                )
            })
            .collect::<HashMap<_, _>>();
        let mut source_lists = ValueFlowSourceLists::default();
        let mut source_specs = Vec::new();
        for (plan, source) in &unique {
            let mut spec = source.spec.clone();
            if let Some(list) = spec.activation_triggers() {
                let list = source_lists.intern(
                    plan.source_list(list)
                        .iter()
                        .map(|id| ids_by_key[plan.sources[id.index()].spec.key()])
                        .collect(),
                );
                spec = spec.when_sources_reach(list);
            }
            source_specs.push(spec);
        }
        let mut edge_kills = first.edge_kills.to_vec();
        for kill in &mut edge_kills {
            kill.sources = source_lists.intern(
                first
                    .source_list(kill.sources)
                    .iter()
                    .map(|id| ids_by_key[first.sources[id.index()].spec.key()])
                    .collect(),
            );
        }
        let edge_kill_index = build_edge_kill_index(&edge_kills, &carrier_ids)?;
        let sources = source_specs
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                Ok(BoundValueFlowSource {
                    id: ValueFlowSourceId::try_from_index(index)
                        .map_err(|_| ValueFlowPlanError::SourceIdOverflow)?,
                    carrier: *carrier_ids
                        .get(spec.carrier())
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                    activation_triggers: spec.activation_triggers(),
                    spec,
                })
            })
            .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;
        let mut sink_specs = plans
            .iter()
            .flat_map(|plan| plan.sinks.iter().map(|sink| sink.spec.clone()))
            .collect::<Vec<_>>();
        sink_specs.sort_by(|left, right| left.key().cmp(right.key()));
        sink_specs.dedup();
        if sink_specs.len() > MAX_VALUE_FLOW_SINKS
            || sink_specs
                .windows(2)
                .any(|pair| pair[0].key() == pair[1].key())
        {
            return Err(ValueFlowPlanError::DuplicateEventKey);
        }
        let sinks = sink_specs
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                Ok(BoundValueFlowSink {
                    id: ValueFlowSinkId::try_from_index(index)
                        .map_err(|_| ValueFlowPlanError::SinkIdOverflow)?,
                    carrier: *carrier_ids
                        .get(spec.carrier())
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                    spec,
                })
            })
            .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;

        let carrier_components = build_carrier_components(carriers.len(), &local_rules);
        let fallback_locations =
            build_fallback_location_index(&carriers, &carrier_ids, &carrier_components);
        let fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&first.root)
                .chain(first.snapshot_procedures.iter())
                .collect::<Vec<_>>(),
            &carrier_ids,
            &carrier_components,
        );
        let local_rule_point_index = build_local_rule_point_index(&local_rules);
        let call_rule_reverse_index = build_call_rule_reverse_index(&call_rules);
        let source_index = build_observation_index(&sources, |source| ObservationKey {
            point: source.spec.point().clone(),
            phase: source.spec.phase(),
        });
        let sink_index = build_observation_index(&sinks, |sink| ObservationKey {
            point: sink.spec.point().clone(),
            phase: sink.spec.phase(),
        });

        Ok(Self {
            guard_projection_mode: first.guard_projection_mode,
            root: first.root.clone(),
            unmodeled_call_behavior: first.unmodeled_call_behavior,
            endpoint_projections: first.endpoint_projections,
            external_summaries: first.external_summaries.clone(),
            curated_call_models: first.curated_call_models.clone(),
            interference_shared_carriers: interference_shared_carriers(&carriers),
            carriers: carriers.into_boxed_slice(),
            carrier_keys: carrier_keys.into_boxed_slice(),
            carrier_ids,
            local_rules: local_rules.into_boxed_slice(),
            local_rule_point_index,
            call_rules: call_rules.into_boxed_slice(),
            contextual_bindings: first.contextual_bindings,
            call_rule_reverse_index,
            fallback_profiles: fallback_profiles.into_boxed_slice(),
            fallback_locations,
            summary_location_bindings: summary_location_bindings.into_boxed_slice(),
            source_key_order: source_key_order(&sources),
            sources: sources.into_boxed_slice(),
            source_index,
            sinks: sinks.into_boxed_slice(),
            sink_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            infeasible_points: first.infeasible_points.clone(),
            snapshot_procedures: first.snapshot_procedures.clone(),
            binding_pairs: first.binding_pairs.clone(),
            call_binding_index: CallBindingIndex::new(
                &first.binding_pairs,
                &first.incomplete_binding_calls,
            ),
            resolved_external_calls: first.resolved_external_calls.clone(),
            collection_cell_calls: first.collection_cell_calls.clone(),
            payload_calls: first.payload_calls.clone(),
            payload_projections: first.payload_projections.clone(),
            discovery_status: first.discovery_status,
            first_incomplete_cause: plans
                .iter()
                .find_map(|plan| plan.first_incomplete_cause.clone()),
            incomplete_causes: canonical_incomplete_causes(
                plans
                    .iter()
                    .flat_map(|plan| plan.incomplete_causes.iter().cloned())
                    .collect(),
            ),
            snapshot_discoveries: first.snapshot_discoveries.clone(),
            snapshot_completeness: SnapshotCompletenessIndex::new(
                &first.snapshot_procedures,
                &first.snapshot_discoveries,
            ),
            snapshot_selection_domains: first.snapshot_selection_domains.clone(),
            non_snapshot_discovery_complete: plans
                .iter()
                .all(|plan| plan.non_snapshot_discovery_complete),
            endpoint_discovery_complete: plans.iter().all(|plan| plan.endpoint_discovery_complete),
            // Propagation compatibility already requires this exact ledger.
            incomplete_binding_calls: first.incomplete_binding_calls.clone(),
            ambiguous_dispatch: plans.iter().any(|plan| plan.ambiguous_dispatch),
            discovery_complete: plans.iter().all(|plan| plan.discovery_complete),
            structural_discovery_complete: plans
                .iter()
                .all(|plan| plan.structural_discovery_complete),
            owner: Arc::new(()),
        })
    }

    pub fn carrier_id(&self, carrier: &ValueFlowCarrier) -> Option<ValueFlowCarrierId> {
        self.carrier_ids.get(carrier).copied().or_else(|| {
            // A call boundary can be re-materialized after the plan inputs
            // were collected. Stable carrier identity still proves that the
            // live handle names the plan's retained entity, even when pointer
            // equality misses the per-materialization reverse map.
            carrier
                .stable_key()
                .ok()
                .and_then(|key| self.carrier_id_for_key(&key))
        })
    }

    pub const fn discovery_status(&self) -> SemanticInputStatus {
        self.discovery_status
    }

    /// The first discovery input, in the plan's deterministic input order, that
    /// prevented `discovery_complete` (#1952). `None` exactly when discovery is
    /// complete.
    pub const fn first_incomplete_cause(&self) -> Option<&ValueFlowIncompleteCause> {
        self.first_incomplete_cause.as_ref()
    }

    /// Canonical, typed, deduplicated causes encountered in this run.
    /// No per-finding relevance is implied by membership.
    pub fn incomplete_causes(&self) -> &[ValueFlowIncompleteCause] {
        &self.incomplete_causes
    }

    /// Project the retained causes onto this execution, after model installation.
    /// Keep the ranked first cause leading whenever it remains undischargeable.
    /// Raw discovery provenance remains available through `incomplete_causes`.
    /// An empty inventory does not prove complete execution: termination and
    /// coverage still need their own explanation at the reporting boundary.
    pub fn remaining_incomplete_causes<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
    ) -> Vec<&ValueFlowIncompleteCause> {
        let origin_only = !self.contextual_bindings
            && result.reached().iter().all(|reached| {
                reached.entry().call_context().calls().is_empty()
                    && !reached.entry().call_context().was_truncated()
            });
        self.first_incomplete_cause
            .iter()
            .chain(
                self.incomplete_causes
                    .iter()
                    .filter(|cause| Some(*cause) != self.first_incomplete_cause.as_ref()),
            )
            .filter(|cause| {
                let call = match cause {
                    ValueFlowIncompleteCause::CallResolution { call, .. } => call,
                    ValueFlowIncompleteCause::CallBinding { call, .. }
                    | ValueFlowIncompleteCause::CallBindingCoverage { call, .. }
                        if self.curated_model_for_call(call).is_some() =>
                    {
                        call
                    }
                    _ => return true,
                };
                // The raw cause has no call context. Until it carries exact
                // contextual coverage, retain it whenever a contextual solve
                // prevents the origin-only completeness predicate from proving it.
                !origin_only
                    || !self.call_boundaries_are_fully_modeled(
                        result,
                        call,
                        &OracleCallContext::empty(),
                        SummaryProofRequirement::AcceptAuthoredComplete,
                    )
            })
            .collect()
    }

    pub const fn has_ambiguous_dispatch(&self) -> bool {
        self.ambiguous_dispatch
    }

    pub const fn discovery_complete(&self) -> bool {
        self.discovery_complete
    }

    pub(crate) fn owner(&self) -> &Arc<()> {
        &self.owner
    }

    /// Whether every row this run reached sits in a procedure this plan has a
    /// snapshot for, with every call at that point either bound by this plan or
    /// fully modeled by this result's boundaries.
    ///
    /// This quantifier ranges over `result.reached()`, so a result with fewer
    /// rows satisfies it more easily. That matters because a reuse-backed solve
    /// really does have fewer: binding a reusable summary for a callee replaces
    /// the callee's whole body, so nothing that callee calls is entered and the
    /// subtree contributes no reached row and no coverage row (#2291).
    ///
    /// A replay therefore cannot report a completeness the fresh solve refuses,
    /// but not because of anything in this predicate. Two properties of the
    /// summary itself carry it, and #2296 constructed the three subtree shapes
    /// -- an unmodeled dispatch boundary, an unproven relation, a capability
    /// gap -- that would otherwise break it.
    ///
    /// First, a summary exists only because some solve reported itself complete.
    /// `solve_taint_with_reusable_summaries` in
    /// `crate::taint::summary` returns
    /// `TaintTransferSummaryCacheStatus::Incomplete` and publishes nothing when
    /// its own result's `is_complete()` is false, and
    /// `project_complete_taint_summaries` refuses the projection for the same
    /// reason. That verdict is this predicate, applied by a solve that did walk
    /// the subtree. So the subtree's state is recorded in the summary's
    /// existence, not in the rows the replay drops.
    ///
    /// Second, the summary is looked up under a key that pins the analysis
    /// inputs of that subtree. The taint summary key carries a dependency
    /// contract: the transitive closure of the summarized procedure's declared
    /// dependencies, each with the value-flow carrier identity this plan would
    /// give it (`Self::carrier_summary_identities`), which includes the curated
    /// call models, external summary fingerprints, snapshot presence, local and
    /// call rules, and unmodeled call behavior that decide whether a construct
    /// in that subtree is discharged. A summary published under a plan that
    /// models the subtree cannot be bound by a plan that does not.
    ///
    /// Both rest on the dependency closure naming what the body calls. When it
    /// does not, the solver refuses the summary rather than trusting it: see
    /// `SummaryCalledProcedures` in `crate::dataflow`. The tests that
    /// pin all of this are in `tests/suite_semantic/taint_client.rs`, named for
    /// the three subtree shapes.
    ///
    /// One coverage-derived projection does diverge, deliberately and
    /// documented: `Self::public_semantic_status` merges retained semantic
    /// boundary statuses without applying the models that discharge them, so a
    /// replay that retained no boundary reports `Complete` where the fresh
    /// solve reports the subtree's raw status. CodeQuery's ordinary value-flow
    /// search paths still use the non-reusable entry point. Class-set type flow
    /// is a reuse-backed consumer, but it never uses an omitted row to prove a
    /// root sink absent: a zero-entry root row is admitted only when every
    /// current sink has a remapped Meeting, under the exact procedure,
    /// dependency, dispatch-read, and root-surface identities. Otherwise it
    /// continues with the ordinary root solve while retaining eligible callee
    /// reuse. The tests
    /// `a_modeled_subtree_construct_reuses_a_non_leaf_callee_without_claiming_more_completeness`,
    /// `complete_root_meetings_skip_fresh_solving_with_identical_class_sets`,
    /// and `root_summary_missing_a_current_sink_continues_with_callee_reuse`
    /// pin those two contracts.
    fn execution_discovery_modeled<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        requirement: SummaryProofRequirement,
    ) -> bool {
        // The plan retains contextual transfer rows, but this completeness
        // predicate still quantifies origin-only binding coverage. It cannot
        // certify a contextual execution (or an unsupported client's refusal)
        // until the exact execution-context coverage ledger is retained here.
        !self.contextual_bindings
            && result.reached().iter().all(|reached| {
                reached.entry().call_context().calls().is_empty()
                    && !reached.entry().call_context().was_truncated()
            })
            && self.structural_discovery_complete
            && result.reached().iter().all(|reached| {
                let procedure = reached.point().procedure();
                self.has_snapshot(procedure)
                    && procedure
                        .semantics()
                        .point(reached.point().id())
                        .is_some_and(|point| {
                            point.events.iter().all(|event| match event.effect {
                                SemanticEffect::Invoke { call_site } => {
                                    procedure.call_site_handle(call_site).is_some_and(|call| {
                                        (self.has_binding_for_call(&call)
                                            && !result.caller_conversions().contains(&call))
                                            || self.call_boundaries_are_fully_modeled(
                                                result,
                                                &call,
                                                reached.entry().call_context(),
                                                requirement,
                                            )
                                    })
                                }
                                _ => true,
                            })
                        })
            })
    }

    pub(crate) fn execution_result_complete<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
    ) -> bool {
        self.execution_result_modeled(result, SummaryProofRequirement::Derived)
    }

    /// Whether the run is complete once authored-complete external procedure
    /// summaries are accepted as closing their boundaries. A run that is already
    /// complete on derived proof also satisfies this, so callers that want the
    /// distinct `ProvenBySummary` case must additionally require
    /// `!execution_result_complete`.
    pub(crate) fn execution_result_complete_accepting_authored_summaries<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
    ) -> bool {
        self.execution_result_modeled(result, SummaryProofRequirement::AcceptAuthoredComplete)
    }

    /// Whether this run terminated precisely and every open edge and boundary
    /// it retained is discharged.
    ///
    /// Like `Self::execution_discovery_modeled`, every quantifier here ranges
    /// over rows a reuse-backed solve can be missing: `result.coverage()` is
    /// accumulated as the solver walks edges and materializes call transfers,
    /// so a skipped subtree contributes no unproven edge, no partial edge, and
    /// no boundary. See that function's comment for why a replay still cannot
    /// claim a completeness the fresh solve refuses (#2296), and for the one
    /// coverage-derived projection that does diverge.
    fn execution_result_modeled<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        requirement: SummaryProofRequirement,
    ) -> bool {
        let fixed_point = result.termination().is_fixed_point();
        let execution_discovery =
            fixed_point && self.execution_discovery_modeled(result, requirement);
        let discovery_closed = execution_discovery && self.discovery_closed_by(result, requirement);
        if !fixed_point || !execution_discovery || !discovery_closed {
            return false;
        }
        let fully_modeled_calls = result
            .coverage()
            .boundaries()
            .iter()
            .filter_map(|boundary| {
                let call = boundary.origin()?;
                self.call_boundaries_are_fully_modeled(
                    result,
                    call,
                    boundary.call_context(),
                    requirement,
                )
                .then_some((call, boundary.call_context()))
            })
            .collect::<Vec<_>>();
        let abort_paths_only_unwind = std::cell::OnceCell::new();
        let edge_is_discharged = |edge: &crate::dataflow::SummaryEdge| {
            (matches!(
                edge.kind(),
                IcfgEdgeKind::CallToNormalContinuation
                    | IcfgEdgeKind::CallToExceptionalContinuation
            ) && edge
                .origin()
                .is_some_and(|origin| fully_modeled_calls.contains(&(origin, edge.call_context()))))
                || self.exceptional_return_edge_is_abort_only(edge, &abort_paths_only_unwind)
        };
        result
            .coverage()
            .unproven_edges()
            .iter()
            .all(edge_is_discharged)
            && result
                .coverage()
                .partial_edges()
                .iter()
                .all(edge_is_discharged)
            && result.coverage().boundaries().iter().all(|boundary| {
                self.boundary_is_fully_modeled(
                    result,
                    boundary,
                    requirement,
                    &abort_paths_only_unwind,
                )
            })
    }

    /// Whether typed discovery is closed for this execution result (#1952):
    /// every non-snapshot input is complete, and every snapshot is either
    /// complete (possibly refined by this plan's own bindings) or refinable
    /// with each residual call fully modeled by this result's boundaries (a
    /// complete external summary or curated model).
    fn discovery_closed_by<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        requirement: SummaryProofRequirement,
    ) -> bool {
        self.endpoint_discovery_complete
            && self.incomplete_binding_calls.iter().all(|call| {
                // Only a curated model may answer an incomplete binding input:
                // it is an authored claim about the call's whole behavior. An
                // external pack summary keeps the pre-existing strictness.
                self.curated_model_for_call(call).is_some()
                    && self.call_boundaries_are_fully_modeled(
                        result,
                        call,
                        &OracleCallContext::empty(),
                        requirement,
                    )
            })
            && self
                .snapshot_discoveries
                .iter()
                .all(|discovery| match discovery {
                    SnapshotDiscovery::Complete => true,
                    SnapshotDiscovery::Incomplete { .. } => false,
                    SnapshotDiscovery::Refinable { calls } => calls.iter().all(|call| {
                        self.call_boundaries_are_fully_modeled(
                            result,
                            call,
                            &OracleCallContext::empty(),
                            requirement,
                        )
                    }),
                })
    }

    fn call_boundaries_are_fully_modeled<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        requirement: SummaryProofRequirement,
    ) -> bool {
        if result.caller_conversions().contains(call) {
            return false;
        }
        let mut saw_dispatch = false;
        let allocation_call =
            crate::analyzer::semantic::workspace_oracle::allocation_call_is_dischargeable(
                call.procedure().semantics(),
                call.procedure()
                    .semantics()
                    .call_site(call.id())
                    .expect("call boundary origin must remain live"),
            );
        for boundary in result.coverage().boundaries().iter().filter(|boundary| {
            boundary.origin() == Some(call) && boundary.call_context() == context
        }) {
            match boundary.kind() {
                SummaryBoundaryKind::Dispatch(_) => {
                    saw_dispatch = true;
                    if !allocation_call {
                        let modeled =
                            self.dispatch_boundary_is_fully_modeled(result, boundary, requirement);
                        if !modeled {
                            return false;
                        }
                    }
                }
                SummaryBoundaryKind::Semantic(_) => {}
                SummaryBoundaryKind::Limit(_) | SummaryBoundaryKind::Continuation { .. } => {
                    return false;
                }
            }
        }
        // A fully bindable curated model answers a residual refinement call
        // even when the run recorded no dispatch boundary for it: a plan that
        // deliberately binds no callee for a modeled call (a policy-declared
        // external model, #2691) leaves the call with neither a binding nor a
        // boundary, and the model's transfers are the call's complete
        // semantics, exactly as in `dispatch_boundary_is_fully_modeled`.
        saw_dispatch
            || allocation_call
            || self.curated_model_for_call(call).is_some_and(|model| {
                self.model_is_fully_bindable(
                    call,
                    model.transfers(),
                    SummaryProofRequirement::Derived,
                    SummaryCallBinding::default(),
                )
            })
    }

    fn boundary_is_fully_modeled<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        boundary: &SummaryBoundary,
        requirement: SummaryProofRequirement,
        abort_paths_only_unwind: &std::cell::OnceCell<bool>,
    ) -> bool {
        if matches!(boundary.kind(), SummaryBoundaryKind::Semantic(_)) {
            if self.exceptional_exit_boundary_is_abort_only(boundary, abort_paths_only_unwind) {
                return true;
            }
            return boundary.origin().is_some_and(|call| {
                self.call_boundaries_are_fully_modeled(
                    result,
                    call,
                    boundary.call_context(),
                    requirement,
                )
            });
        }
        if boundary.origin().is_some_and(|call| {
            crate::analyzer::semantic::workspace_oracle::allocation_call_is_dischargeable(
                call.procedure().semantics(),
                call.procedure()
                    .semantics()
                    .call_site(call.id())
                    .expect("call boundary origin must remain live"),
            )
        }) {
            return true;
        }
        self.dispatch_boundary_is_fully_modeled(result, boundary, requirement)
    }

    /// Whether an exceptional-exit profile boundary reports only unlowered
    /// implicit abort edges that cannot carry a value (#1952).
    ///
    /// The exit profile keeps an `Unsupported` exceptional-control-flow status
    /// when a procedure's implicit abort edges are not lowered. When no
    /// procedure in this plan runs user code on an abort path -- no handler
    /// and no cleanup body anywhere in the analyzed region -- those edges can
    /// only unwind, so the boundary cannot hide a flow the demanded endpoints
    /// could observe. One handler anywhere keeps every such boundary open,
    /// because a callee's implicit throw decides that handler's reachability.
    /// The solver coverage's semantic-status merge, minus the abort-only
    /// exceptional-exit boundaries this plan's completion logic discharges
    /// (#1952), so public projections and completion agree on one status.
    pub fn public_semantic_status<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
    ) -> SemanticInputStatus {
        // A solve that replayed a cross-query reusable summary retained none of
        // the skipped subtree's coverage boundaries, so folding the boundaries
        // that are present would answer `Complete` for material this result
        // never looked at (#2296). The envelope for that subtree is not in the
        // result at all, which is exactly what `Unknown` states; a consumer
        // that needs the raw statuses must solve through the non-reusable
        // entry point, as the CodeQuery value-flow search paths do.
        let seed = if result.metrics().reusable_summary_hits > 0 {
            SemanticInputStatus::Unknown
        } else {
            SemanticInputStatus::Complete
        };
        let abort_paths_only_unwind = std::cell::OnceCell::new();
        result
            .coverage()
            .boundaries()
            .iter()
            .filter(|boundary| {
                !self.exceptional_exit_boundary_is_abort_only(boundary, &abort_paths_only_unwind)
            })
            .filter_map(|boundary| match boundary.kind() {
                SummaryBoundaryKind::Semantic(status) => Some(*status),
                SummaryBoundaryKind::Dispatch(_)
                | SummaryBoundaryKind::Limit(_)
                | SummaryBoundaryKind::Continuation { .. } => None,
            })
            .fold(seed, |current, incoming| current.merge(incoming))
    }

    fn exceptional_exit_boundary_is_abort_only(
        &self,
        boundary: &SummaryBoundary,
        abort_paths_only_unwind: &std::cell::OnceCell<bool>,
    ) -> bool {
        let SummaryBoundaryKind::Semantic(SemanticInputStatus::Unsupported {
            capability: crate::analyzer::semantic::SemanticCapability::ExceptionalControlFlow,
        }) = boundary.kind()
        else {
            return false;
        };
        if boundary.origin().is_some()
            || boundary.at().id()
                != boundary
                    .at()
                    .procedure()
                    .semantics()
                    .exceptional_exit_point()
        {
            return false;
        }
        *abort_paths_only_unwind.get_or_init(|| self.abort_paths_only_unwind())
    }

    /// Whether an exceptional-return edge was weakened only by the same
    /// implicit-abort profile that completion discharges at the callee's
    /// exceptional-exit boundary.
    ///
    /// Return projection attaches the profile's proof and completeness to the
    /// edge as well as publishing its semantic boundary. Its structured marker
    /// is present only when the incoming call transfer was independently
    /// proven and complete, so this discharge cannot forgive dispatch or call
    /// evaluation uncertainty. Rendered proof text is deliberately not parsed.
    fn exceptional_return_edge_is_abort_only(
        &self,
        edge: &crate::dataflow::SummaryEdge,
        abort_paths_only_unwind: &std::cell::OnceCell<bool>,
    ) -> bool {
        if edge.kind() != IcfgEdgeKind::ExceptionalReturn || !edge.implicit_abort_only() {
            return false;
        }
        *abort_paths_only_unwind.get_or_init(|| self.abort_paths_only_unwind())
    }

    fn abort_paths_only_unwind(&self) -> bool {
        self.summary_procedures().all(|procedure| {
            !crate::analyzer::semantic::workspace_oracle::abort_paths_run_user_code(
                procedure.semantics(),
            )
        })
    }

    fn dispatch_boundary_is_fully_modeled<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        boundary: &SummaryBoundary,
        requirement: SummaryProofRequirement,
    ) -> bool {
        let Some(call) = boundary.origin() else {
            return false;
        };
        if result.caller_conversions().contains(call) {
            return false;
        }
        let SummaryBoundaryKind::Dispatch(kind) = boundary.kind() else {
            return false;
        };
        if let Some((summary, actual_to_formal)) = self.external_summary_for_boundary(kind) {
            let summary_complete = summary.completeness().is_complete();
            let bindable = self.model_is_fully_bindable(
                call,
                summary.transfers(),
                requirement,
                actual_to_formal,
            );
            let authored_complete = summary_complete && bindable;
            return match requirement {
                SummaryProofRequirement::Derived => {
                    // An empty authored relation still closes a call by a
                    // model claim; vacuous transfer checks are not body proof.
                    matches!(summary.key().identity().origin(), SummaryOrigin::Inferred)
                        && matches!(boundary.proof(), Some(ProofStatus::Proven))
                        && authored_complete
                }
                // A retained canonical callee from an unresolved lookup can
                // select and contribute an authored model, but the model is
                // not proof that the unresolved target set was complete.
                SummaryProofRequirement::AcceptAuthoredComplete => {
                    matches!(boundary.proof(), Some(ProofStatus::Proven)) && authored_complete
                }
            };
        }
        if self.is_exact_class_residual(call, kind) {
            return true;
        }
        if matches!(kind, DispatchBoundaryKind::Unresolved)
            && matches!(requirement, SummaryProofRequirement::AcceptAuthoredComplete)
            && self
                .authored_arm_closure(result, call, boundary.call_context())
                .is_some()
        {
            return true;
        }
        if self.resolved_constructor_boundary(call, kind) {
            return true;
        }
        // A curated model is a Bifrost-authored fallback, not an external pack
        // summary, so it always answers to the derived requirement.
        self.curated_model_for_call(call).is_some_and(|model| {
            self.model_is_fully_bindable(
                call,
                model.transfers(),
                SummaryProofRequirement::Derived,
                SummaryCallBinding::default(),
            )
        })
    }

    /// The contract-claiming external summary that closes this call's named
    /// external boundary or residual blanket-refinement arm, if the guards
    /// permit the closure (#2342, #2371).
    ///
    /// The named-target arm is addressed directly by its activated summary. A
    /// call whose language adapter also retained a blanket "the target may
    /// select an override" gap carries a residual `Unresolved` arm beside it.
    /// That residual names no target, so `external_summary_for_boundary` cannot
    /// address it directly.
    ///
    /// A contract-claiming summary for the exact target named on the call is an
    /// assertion about every implementation of that target, so it answers the
    /// residual arm too -- that is the "external residual" half of #2371's
    /// discharge rule. The guards keep that from becoming a blanket amnesty:
    ///
    ///   * The caller admits only `AcceptAuthoredComplete`, so `Complete` keeps
    ///     asking `Derived` and authored trust still cannot launder into it
    ///     (#1916).
    ///   * Only a sibling `External` or `Unmaterialized` arm that names its
    ///     target qualifies. `External(None)`, `Deferred`, `Truncated`, and a
    ///     second `Unresolved` arm name none, and a `Limit` or `Continuation`
    ///     boundary is not a dispatch arm at all -- none of them can carry the
    ///     summary, so a genuinely ambiguous target set still refuses.
    ///   * A receiver-bearing summary must carry an explicit
    ///     `covers_overrides` claim (#2371). A receiverless target has no
    ///     overrides to cover, so authored completeness is already a statement
    ///     about its whole target set. In both cases the summary must be fully
    ///     bindable at this call.
    ///   * The call must have no analyzed callee of its own. A call that both
    ///     enters a workspace body and names an unmaterialized declaration --
    ///     an interface member with one visible implementor, say -- has a
    ///     target set the summary does not describe, and its residual arm is
    ///     about the implementors nobody enumerated. That is exactly the
    ///     genuine ambiguity the residual arm exists to report, so it refuses.
    ///
    /// When a residual exists, this closure is the "external residual" half of
    /// the discharge rule only. The "workspace half" -- CHA proving the
    /// workspace implementors of the resolved declaring member enumerated,
    /// possibly empty -- is proven upstream in `workspace_oracle::dispatch`.
    /// A call whose only named target is an unmaterialized external member
    /// carries no workspace declaration to run CHA against, so that half is
    /// proven instead from the analyzer's complete short-name index. When it
    /// cannot be proven the call gets an additional `Truncated` arm that this
    /// closure cannot address (`Truncated` is excluded above), so
    /// `call_boundaries_are_fully_modeled` still refuses the call as a whole.
    /// This closure never has to ask that question itself.
    ///
    /// A sibling arm that names a target the activated packs do not summarize
    /// fails `call_boundaries_are_fully_modeled` on its own turn through the
    /// loop, so this closure cannot rescue a call that has an unmodeled arm.
    fn authored_arm_closure<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        call: &CallSiteHandle,
        context: &OracleCallContext,
    ) -> Option<AuthoredArmClosure> {
        let target = result
            .coverage()
            .boundaries()
            .iter()
            .filter(|sibling| sibling.origin() == Some(call) && sibling.call_context() == context)
            .find_map(|sibling| {
                let SummaryBoundaryKind::Dispatch(kind) = sibling.kind() else {
                    return None;
                };
                Self::authored_dispatch_target(kind)
            })?;
        self.authored_target_closure(call, context, target)
    }

    fn authored_dispatch_target(kind: &DispatchBoundaryKind) -> Option<&SemanticLocator> {
        match kind {
            DispatchBoundaryKind::External(Some(target))
            | DispatchBoundaryKind::Unmaterialized(target) => Some(target),
            DispatchBoundaryKind::External(None)
            | DispatchBoundaryKind::Deferred { .. }
            | DispatchBoundaryKind::Unresolved
            | DispatchBoundaryKind::HierarchyUnenumerated
            | DispatchBoundaryKind::Truncated => None,
        }
    }

    fn authored_target_closure(
        &self,
        call: &CallSiteHandle,
        context: &OracleCallContext,
        target: &SemanticLocator,
    ) -> Option<AuthoredArmClosure> {
        if context.was_truncated() || self.has_binding_for_call(call) {
            return None;
        }
        authored_summary_closure(
            call,
            context,
            target,
            &self.external_summaries,
            self.is_resolved_external_call(call),
            |transfers, actual_to_formal| {
                self.model_is_fully_bindable(
                    call,
                    transfers,
                    SummaryProofRequirement::AcceptAuthoredComplete,
                    actual_to_formal,
                )
            },
        )
    }

    /// Validate one retained path and its endpoint call obligations. Exact
    /// call/target association comes from the path, never a run-wide closure list.
    /// Returns the authored closures the path relies on when every hop is
    /// proven and complete, counting a complete, exactly bound authored
    /// summary from an active pack as closing its call (#5218); `None` when
    /// the path cannot establish certainty. Raw authored edge proof remains
    /// unchanged.
    pub(crate) fn certain_witness_closures<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
        witness: &SummaryWitness,
        source: &ValueFlowSourceSpec,
        sink: &ValueFlowSinkSpec,
    ) -> Option<Vec<AuthoredArmClosure>> {
        // Contextual execution lacks a retained binding-coverage ledger, as
        // in execution_discovery_modeled. A local suffix cannot supply it.
        if self.contextual_bindings || witness.truncated() || witness.steps().is_empty() {
            return None;
        }
        let mut closures = Vec::new();
        let first = witness
            .steps()
            .iter()
            .position(|step| step.source() == source.point())?;
        // Endpoint selection can require dispatch even when the witness stops
        // before the invocation edge. Structural syntax and declared signatures
        // establish their endpoints independently of executable dispatch.
        for call in source
            .dispatch_obligations()
            .iter()
            .chain(sink.dispatch_obligations())
        {
            if result.caller_conversions().contains(call) {
                return None;
            }
            let context = OracleCallContext::empty();
            let has_open_boundary = result.coverage().boundaries().iter().any(|boundary| {
                boundary.origin() == Some(call) && boundary.call_context() == &context
            });
            if self.has_binding_for_call(call)
                && !self.incomplete_binding_calls.contains(call)
                && !has_open_boundary
            {
                continue;
            }
            if !self.call_boundaries_are_fully_modeled(
                result,
                call,
                &context,
                SummaryProofRequirement::AcceptAuthoredComplete,
            ) {
                return None;
            }
            // A summary that closes an endpoint dispatch is a dependency
            // even when the witness does not traverse a model transfer.
            for boundary in result.coverage().boundaries().iter().filter(|boundary| {
                boundary.origin() == Some(call) && boundary.call_context() == &context
            }) {
                let SummaryBoundaryKind::Dispatch(kind) = boundary.kind() else {
                    continue;
                };
                let closure =
                    if self
                        .external_summary_for_boundary(kind)
                        .is_some_and(|(summary, _)| {
                            matches!(
                                summary.key().identity().origin(),
                                SummaryOrigin::External(_)
                            )
                        })
                    {
                        let target = Self::authored_dispatch_target(kind)?;
                        Some(self.authored_target_closure(call, &context, target)?)
                    } else if matches!(kind, DispatchBoundaryKind::Unresolved) {
                        self.authored_arm_closure(result, call, &context)
                    } else {
                        None
                    };
                if let Some(closure) = closure
                    && !closures.contains(&closure)
                {
                    closures.push(closure);
                }
            }
        }
        for step in &witness.steps()[first..] {
            if step
                .origin()
                .is_some_and(|call| result.caller_conversions().contains(call))
            {
                return None;
            }
            if matches!(step.kind(), SummaryWitnessStepKind::EndSummaryGap(_)) {
                return None;
            }
            let continuation = matches!(
                step.kind(),
                SummaryWitnessStepKind::Edge(
                    IcfgEdgeKind::CallToNormalContinuation
                        | IcfgEdgeKind::CallToExceptionalContinuation
                )
            );
            let closure = if continuation && !self.has_binding_for_call(step.origin()?) {
                let call = step.origin()?;
                if !self.call_boundaries_are_fully_modeled(
                    result,
                    call,
                    &OracleCallContext::empty(),
                    SummaryProofRequirement::AcceptAuthoredComplete,
                ) {
                    return None;
                }
                match step.boundary().and_then(Self::authored_dispatch_target) {
                    Some(target) => {
                        self.authored_target_closure(call, &OracleCallContext::empty(), target)
                    }
                    None => self.authored_arm_closure(result, call, &OracleCallContext::empty()),
                }
            } else {
                None
            };
            if let Some(closure) = closure {
                if !closures.contains(&closure) {
                    closures.push(closure);
                }
            } else if !matches!(step.proof(), ProofStatus::Proven)
                || !matches!(step.completeness(), EvidenceCompleteness::Complete)
            {
                // A derived modeled continuation can carry raw adapter gaps.
                // It is discharged only by the existing derived call guards.
                if !continuation
                    || !self.call_boundaries_are_fully_modeled(
                        result,
                        step.origin()?,
                        &OracleCallContext::empty(),
                        SummaryProofRequirement::Derived,
                    )
                {
                    return None;
                }
            }
        }
        Some(closures)
    }

    /// Retain valid authored identities on this source-to-sink path even when
    /// review or some other step prevents the path from establishing certainty.
    pub(crate) fn witness_arm_closures(
        &self,
        witness: &SummaryWitness,
        source: &ProgramPointHandle,
    ) -> Vec<AuthoredArmClosure> {
        let Some(first) = witness
            .steps()
            .iter()
            .position(|step| step.source() == source)
        else {
            return Vec::new();
        };
        let mut closures = Vec::new();
        for step in &witness.steps()[first..] {
            let Some(call) = step.origin() else {
                continue;
            };
            let Some(target) = step.boundary().and_then(Self::authored_dispatch_target) else {
                continue;
            };
            if let Some(closure) =
                self.authored_target_closure(call, &OracleCallContext::empty(), target)
                && !closures.contains(&closure)
            {
                closures.push(closure);
            }
        }
        closures
    }

    /// Every dispatch boundary this result closed by an authored-complete
    /// external summary, in call order (#2342).
    ///
    /// A run that concludes `ProvenBySummary` because of such a closure must be
    /// able to say which authored claim proved it, so this is retained on the
    /// result rather than recomputed by a consumer that would have to
    /// re-derive the guards.
    pub fn authored_arm_closures<Fact>(
        &self,
        result: &SummaryDataflowResult<Fact>,
    ) -> Vec<AuthoredArmClosure> {
        let mut closures = Vec::new();
        for boundary in result.coverage().boundaries() {
            let (Some(call), SummaryBoundaryKind::Dispatch(kind)) =
                (boundary.origin(), boundary.kind())
            else {
                continue;
            };
            let closure = if matches!(kind, DispatchBoundaryKind::Unresolved) {
                self.authored_arm_closure(result, call, boundary.call_context())
            } else {
                Self::authored_dispatch_target(kind).and_then(|target| {
                    self.authored_target_closure(call, boundary.call_context(), target)
                })
            };
            if let Some(closure) = closure
                && !closures.iter().any(|existing: &AuthoredArmClosure| {
                    existing.call == closure.call
                        && existing.context == closure.context
                        && existing.target == closure.target
                })
            {
                closures.push(closure);
            }
        }
        closures
    }

    fn model_is_fully_bindable(
        &self,
        call: &CallSiteHandle,
        transfers: &[SummaryTransfer],
        requirement: SummaryProofRequirement,
        actual_to_formal: SummaryCallBinding<'_>,
    ) -> bool {
        transfers.iter().all(|transfer| {
            let evidence = transfer.evidence();
            let evidence_ok = match requirement {
                SummaryProofRequirement::Derived => summary_evidence_is_proven_complete(evidence),
                // `bind_compiled_procedure_summaries` stamps an external transfer
                // unproven, because a summary is an authored assertion about a
                // body Bifrost never analyzed (#1916). An authored-complete
                // summary still carries complete evidence, so accept completeness
                // alone when the summary-backed tier is the question.
                SummaryProofRequirement::AcceptAuthoredComplete => evidence.is_complete(),
            };
            let contents_bound = !self.endpoint_projections
                || transfer.preserves_member_contents()
                || self
                    .summary_port_carrier(call, transfer.exit().port(), actual_to_formal)
                    .is_none_or(|output| {
                        !self.carriers.iter().any(|demand| {
                            demand != &self.carriers[output.index()]
                                && substitute_carrier_prefix(
                                    demand,
                                    &self.carriers[output.index()],
                                    &self.carriers[output.index()],
                                    ValueFlowPlanLimits::default().max_access_path,
                                )
                                .ok()
                                .flatten()
                                .is_some()
                        })
                    });
            evidence_ok
                && contents_bound
                && match self.summary_input_binding(call, transfer.input(), actual_to_formal) {
                    SummaryInputBinding::Carrier(_) => {
                        self.summary_port_carrier(
                            call,
                            transfer.exit().port(),
                            actual_to_formal,
                        )
                            .is_some()
                            // A live exit value without a carrier makes the
                            // transfer's output unobservable over this plan's
                            // carriers, which is vacuous rather than a
                            // missing-model gap (#3406).
                            || self
                                .summary_port_value(
                                    call,
                                    transfer.exit().port(),
                                    actual_to_formal,
                                )
                                .is_some()
                    }
                    SummaryInputBinding::VacuousConstant
                    | SummaryInputBinding::OmittedArgument
                    | SummaryInputBinding::CarrierlessValue => true,
                    SummaryInputBinding::Unbound => false,
                }
        })
    }

    /// Reuse discovery's per-procedure completeness decision for local pruning.
    /// Refinable has only unresolved call-target gaps: the existing openness
    /// classifier already discharged every relevant non-call gap. Dispatch
    /// cannot hide a local use because receiver and argument operands are
    /// lowered regardless of the selected target, and captures are never
    /// killed. Missing or Incomplete snapshots cannot certify local liveness.
    pub(crate) fn procedure_flow_is_complete(&self, procedure: &ProcedureHandle) -> bool {
        self.snapshot_procedures
            .iter()
            .position(|candidate| candidate == procedure)
            .is_some_and(|index| {
                matches!(
                    self.snapshot_discoveries[index],
                    SnapshotDiscovery::Complete | SnapshotDiscovery::Refinable { .. }
                )
            })
    }

    pub(crate) fn has_snapshot(&self, procedure: &ProcedureHandle) -> bool {
        self.snapshot_procedures
            .iter()
            .any(|candidate| candidate == procedure)
    }

    /// Every procedure the plan mounts: the root and each snapshot.
    pub fn mounted_procedures(&self) -> impl Iterator<Item = &ProcedureHandle> {
        self.summary_procedures()
    }

    /// Whether a curated model already owns `call`.
    pub fn has_curated_call_model(&self, call: &CallSiteHandle) -> bool {
        self.curated_model_for_call(call).is_some()
    }

    /// Whether a curated model owns `call` and every transfer it states is
    /// proven and complete, so the model is the call's whole behavior at the
    /// derived tier (#3757).
    pub fn curated_model_is_proven_complete(&self, call: &CallSiteHandle) -> bool {
        self.curated_model_for_call(call)
            .is_some_and(CuratedCallModel::is_proven_complete)
    }

    pub(crate) fn summary_procedures(&self) -> impl Iterator<Item = &ProcedureHandle> {
        std::iter::once(&self.root).chain(self.snapshot_procedures.iter())
    }

    /// Whether the call-to-return edge must not preserve `carrier` across
    /// `call` on `kind`, because every callee this plan binds the call to
    /// carries that global location itself through a proven, complete rule
    /// (#11031). Preserving it as well would let a fact skip the callee's
    /// stores, so `put(); clear(); run()` would still report the value `clear`
    /// overwrote. An incomplete input, an open or truncated binding set, a
    /// contextual plan, a curated replacement, or a callee that does not touch
    /// the location keeps the preserved copy.
    pub(crate) fn call_replaces_global_location(
        &self,
        call: &CallSiteHandle,
        boundary: Option<&DispatchBoundaryKind>,
        kind: IcfgEdgeKind,
        carrier: ValueFlowCarrierId,
    ) -> bool {
        // Explicit boundaries have their own modeled transfer/preservation
        // semantics. Only an internal bound call can replace this identity.
        if boundary.is_some() {
            return false;
        }
        let rule_kind = match kind {
            IcfgEdgeKind::CallToNormalContinuation => CallFlowRuleKind::NormalReturn,
            IcfgEdgeKind::CallToExceptionalContinuation => CallFlowRuleKind::ExceptionalReturn,
            _ => return false,
        };
        if self.has_contextual_bindings() {
            return false;
        }
        match &self.carriers[carrier.index()] {
            ValueFlowCarrier::Location(location) if is_global_root(location.path().root()) => {}
            _ => return false,
        }
        // Curated models replace native execution even on caller scaffolding
        // with no boundary. Retained native return rules cannot transport this
        // global there; keep identity independently of the model's own rows.
        if self.has_curated_call_model(call) {
            return false;
        }
        // Known-target rules can stay proven when dispatch discovery is open.
        // Replacing passthrough claims every possible callee is represented,
        // so it also needs the call-wide input completeness evidence.
        let Some(targets) = self.call_binding_index.by_call.get(call) else {
            return false;
        };
        if !targets.complete || targets.positions.is_empty() {
            return false;
        }
        for &position in &targets.positions {
            #[cfg(test)]
            self.call_binding_index
                .target_examinations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let callee = &self.binding_pairs[position].1;
            // A binding does not close omitted callee behavior. The index
            // folds all duplicate durable inputs once; Refinable local
            // operands do not establish universal global behavior.
            if !self.snapshot_completeness.is_complete(callee) {
                return false;
            }
            // The reverse index keys on (call, callee, kind, target), so this
            // reads only the rules that already target `carrier`.
            let carried = self
                .call_rules_to_target_in_context(call, callee, rule_kind, carrier, None)
                .any(|rule| {
                    rule.source == carrier
                        && matches!(rule.proof, ProofStatus::Proven)
                        && matches!(rule.completeness, EvidenceCompleteness::Complete)
                });
            if !carried {
                return false;
            }
        }
        true
    }

    pub(crate) fn has_binding_for_call(&self, call: &CallSiteHandle) -> bool {
        self.call_binding_index.by_call.contains_key(call)
    }

    /// Every callee this plan can enter through a concrete call binding.
    ///
    /// An unbound or open call has no pair and therefore cannot consume a
    /// reusable procedure summary. Callees may repeat when several call sites
    /// bind the same procedure; consumers that only test existence can stop at
    /// the first match without allocating a deduplication index.
    pub(crate) fn bound_callees(&self) -> impl Iterator<Item = &ProcedureHandle> {
        self.binding_pairs.iter().map(|(_, callee)| callee)
    }

    /// Every analyzed procedure this plan binds a call of `procedure` to
    /// (#2296).
    ///
    /// A bound call is the only kind that `execution_discovery_modeled` above
    /// accepts without a fully modeled dispatch boundary, so it is also the
    /// only kind whose callee can contribute reached rows to a complete run
    /// without appearing in this plan's own boundary coverage. A reusable
    /// summary provider uses this to check that its summary's validity
    /// contract names those callees, because they are exactly the procedures a
    /// replay skips whose analysis inputs the contract would otherwise not
    /// pin.
    pub(crate) fn bound_callees_of<'plan>(
        &'plan self,
        procedure: &'plan ProcedureHandle,
    ) -> impl Iterator<Item = &'plan ProcedureHandle> {
        self.binding_pairs
            .iter()
            .filter(move |(call, _)| call.procedure() == procedure)
            .map(|(_, callee)| callee)
    }

    pub(crate) fn carrier_summary_identities(
        &self,
    ) -> HashMap<ProcedureHandle, ValueFlowCarrierSummaryIdentity> {
        if self.has_contextual_bindings() {
            return HashMap::default();
        }
        #[derive(Default)]
        struct Builder {
            has_snapshot: bool,
            local_rules: Vec<ValueFlowLocalSummaryRule>,
            call_rules: Vec<ValueFlowCallSummaryRule>,
            curated_models: Vec<ValueFlowCuratedModelSummaryRule>,
            fallback_rules: Vec<ValueFlowFallbackSummaryRule>,
            location_bindings: Vec<ValueFlowLocationBindingSummaryRule>,
            conditional_sources: Vec<ValueFlowConditionalSourceSummaryRule>,
            edge_kills: Vec<ValueFlowEdgeKillSummaryRule>,
        }

        let mut builders = HashMap::<ProcedureHandle, Builder>::default();
        for procedure in self.summary_procedures() {
            builders.entry(procedure.clone()).or_default().has_snapshot |=
                self.has_snapshot(procedure);
        }
        for rule in &self.local_rules {
            builders
                .entry(rule.point.procedure().clone())
                .or_default()
                .local_rules
                .push(ValueFlowLocalSummaryRule {
                    point: rule.point.id(),
                    event_index: rule.event_index,
                    kind: rule.kind,
                    transfer: rule.transfer,
                    source: self.carrier_keys[rule.source.index()].clone(),
                    target: self.carrier_keys[rule.target.index()].clone(),
                    proof: rule.proof.clone(),
                    completeness: rule.completeness.clone(),
                    policy_local: rule.policy_local,
                    strong_update: rule.strong_update,
                    direct_cell_overwrite: rule.direct_cell_overwrite,
                    joins_same_event_alternative: rule.joins_same_event_alternative,
                });
        }
        for rule in &self.call_rules {
            builders
                .entry(rule.call.procedure().clone())
                .or_default()
                .call_rules
                .push(ValueFlowCallSummaryRule {
                    transfer: rule.transfer,
                    call: rule.call.id(),
                    callee_artifact: rule.callee.artifact().key().clone(),
                    callee_declaration: rule.callee.semantics().locator().declaration().clone(),
                    kind: rule.kind,
                    source: self.carrier_keys[rule.source.index()].clone(),
                    target: self.carrier_keys[rule.target.index()].clone(),
                    proof: rule.proof.clone(),
                    completeness: rule.completeness.clone(),
                });
        }
        for model in &self.curated_call_models {
            builders
                .entry(model.call.procedure().clone())
                .or_default()
                .curated_models
                .push(ValueFlowCuratedModelSummaryRule {
                    call: model.call.id(),
                    model: model.model.fingerprint(),
                });
        }
        let mut fallback_component_identities =
            HashMap::<(usize, ProcedureHandle), StableDigest>::default();
        for profile in &self.fallback_profiles {
            let procedure = profile.call.procedure();
            let mut reachable_components = profile
                .reachable_components
                .iter()
                .map(|component| {
                    *fallback_component_identities
                        .entry((*component, procedure.clone()))
                        .or_insert_with(|| {
                            fallback_component_fingerprint(
                                *component,
                                procedure.semantics().locator(),
                                &self.fallback_locations,
                                &self.carrier_keys,
                            )
                        })
                })
                .collect::<Vec<_>>();
            reachable_components.sort_unstable();
            reachable_components.dedup();
            builders
                .entry(profile.call.procedure().clone())
                .or_default()
                .fallback_rules
                .push(ValueFlowFallbackSummaryRule {
                    call: profile.call.id(),
                    inputs: profile
                        .inputs
                        .iter()
                        .map(|carrier| self.carrier_keys[carrier.index()].clone())
                        .collect(),
                    // Dense union-find roots are plan-local. Each digest names
                    // the exact stable location set the component exposes.
                    reachable_components: reachable_components.into_boxed_slice(),
                    normal_output: profile
                        .normal_output
                        .map(|carrier| self.carrier_keys[carrier.index()].clone()),
                    exceptional_output: profile
                        .exceptional_output
                        .map(|carrier| self.carrier_keys[carrier.index()].clone()),
                });
        }
        for binding in &self.summary_location_bindings {
            builders
                .entry(binding.call.procedure().clone())
                .or_default()
                .location_bindings
                .push(ValueFlowLocationBindingSummaryRule {
                    call: binding.call.id(),
                    port: binding.port.clone(),
                    carrier: binding
                        .carrier
                        .map(|carrier| self.carrier_keys[carrier.index()].clone()),
                });
        }
        for source in &self.sources {
            let Some(triggers) = source.spec.activation_triggers() else {
                continue;
            };
            builders
                .entry(source.spec.point().procedure().clone())
                .or_default()
                .conditional_sources
                .push(ValueFlowConditionalSourceSummaryRule {
                    point: source.spec.point().id(),
                    phase: source.spec.phase(),
                    key: source.spec.key().clone(),
                    carrier: self.carrier_keys[source.carrier.index()].clone(),
                    proof: source.spec.proof().clone(),
                    completeness: source.spec.completeness().clone(),
                    triggers: self
                        .source_list_keys(triggers)
                        .into_iter()
                        .cloned()
                        .collect(),
                });
        }
        for kill in &self.edge_kills {
            let carrier = self
                .carrier_ids
                .get(&kill.carrier)
                .copied()
                .expect("a validated edge-kill carrier is bound");
            builders
                .entry(kill.point.procedure().clone())
                .or_default()
                .edge_kills
                .push(ValueFlowEdgeKillSummaryRule {
                    point: kill.point.id(),
                    target: kill.target,
                    kind: kill.kind,
                    carrier: self.carrier_keys[carrier.index()].clone(),
                    labels: kill.labels.clone(),
                    sources: self
                        .source_list_keys(kill.sources)
                        .into_iter()
                        .cloned()
                        .collect(),
                });
        }
        builders
            .into_iter()
            .map(|(procedure, builder)| {
                let external_summaries = self.external_summary_fingerprints_for(&procedure);
                let fallback_globals = if builder.fallback_rules.is_empty() {
                    Box::default()
                } else {
                    self.fallback_locations
                        .bounded_globals
                        .iter()
                        .map(|carrier| self.carrier_keys[carrier.index()].clone())
                        .collect()
                };
                let payload_projection = self
                    .payload_projections
                    .iter()
                    .find(|(owner, _)| owner == &procedure)
                    .map(|(_, identity)| *identity);
                (
                    procedure,
                    ValueFlowCarrierSummaryIdentity {
                        unmodeled_call_behavior: self.unmodeled_call_behavior,
                        external_summaries,
                        fallback_globals,
                        has_snapshot: builder.has_snapshot,
                        payload_projection,
                        local_rules: builder.local_rules.into_boxed_slice(),
                        call_rules: builder.call_rules.into_boxed_slice(),
                        curated_models: builder.curated_models.into_boxed_slice(),
                        fallback_rules: builder.fallback_rules.into_boxed_slice(),
                        location_bindings: builder.location_bindings.into_boxed_slice(),
                        conditional_sources: normalize_summary_conditional_sources(
                            builder.conditional_sources,
                        ),
                        edge_kills: normalize_summary_edge_kills(builder.edge_kills),
                    },
                )
            })
            .collect()
    }

    pub(crate) fn carrier_summary_identity_total_rows(&self) -> usize {
        self.local_rules
            .len()
            .saturating_add(self.call_rules.len())
            .saturating_add(self.curated_call_models.len())
            .saturating_add(self.summary_location_bindings.len())
            .saturating_add(
                self.sources
                    .iter()
                    .filter(|source| source.spec.activation_triggers().is_some())
                    .count(),
            )
            .saturating_add(self.edge_kills.len())
            .saturating_add(
                self.fallback_profiles
                    .iter()
                    .fold(0usize, |total, profile| {
                        total
                            .saturating_add(1)
                            .saturating_add(profile.inputs.len())
                            .saturating_add(profile.reachable_components.len())
                            .saturating_add(usize::from(profile.normal_output.is_some()))
                            .saturating_add(usize::from(profile.exceptional_output.is_some()))
                    }),
            )
            .saturating_add(self.fallback_component_identity_work_rows())
            .saturating_add(self.fallback_locations.bounded_globals.len())
    }

    fn fallback_component_identity_work_rows(&self) -> usize {
        self.fallback_component_identity_work_rows_for(self.fallback_profiles.iter().flat_map(
            |profile| {
                profile
                    .reachable_components
                    .iter()
                    .map(|component| (*component, profile.call.procedure().clone()))
            },
        ))
    }

    fn fallback_component_identity_work_rows_for(
        &self,
        components: impl IntoIterator<Item = (usize, ProcedureHandle)>,
    ) -> usize {
        let components = components.into_iter().collect::<HashSet<_>>();
        components
            .into_iter()
            .fold(0usize, |total, (component, _)| {
                total.saturating_add(1).saturating_add(
                    self.fallback_locations
                        .by_component
                        .get(&component)
                        .map_or(0, Vec::len),
                )
            })
    }

    #[cfg(test)]
    pub(crate) fn fallback_component_identity_rows_of(&self, procedure: &ProcedureHandle) -> usize {
        self.fallback_component_identity_work_rows_for(
            self.fallback_component_ordinals_for(procedure)
                .map(|component| (component, procedure.clone())),
        )
    }

    #[cfg(test)]
    pub(crate) fn fallback_reachable_location_count_of(
        &self,
        procedure: &ProcedureHandle,
    ) -> usize {
        let components = self
            .fallback_component_ordinals_for(procedure)
            .collect::<HashSet<_>>();
        components.into_iter().fold(0usize, |total, component| {
            total.saturating_add(
                self.fallback_locations
                    .by_component
                    .get(&component)
                    .map_or(0, Vec::len),
            )
        })
    }

    #[cfg(test)]
    pub(crate) fn fallback_component_ordinals_of(&self, procedure: &ProcedureHandle) -> Vec<usize> {
        self.fallback_component_ordinals_for(procedure).collect()
    }

    #[cfg(test)]
    fn fallback_component_ordinals_for<'a>(
        &'a self,
        procedure: &'a ProcedureHandle,
    ) -> impl Iterator<Item = usize> + 'a {
        self.fallback_profiles
            .iter()
            .filter(move |profile| profile.call.procedure() == procedure)
            .flat_map(|profile| profile.reachable_components.iter().copied())
    }

    fn external_summary_fingerprints_for(
        &self,
        procedure: &ProcedureHandle,
    ) -> Box<[ExternalSummarySetFingerprint]> {
        let mut fingerprints = Vec::new();
        for call in procedure.semantics().call_sites() {
            let targets: &[CallableTarget] = match &call.declared_targets {
                CallableTargetResolution::Proven(target) => std::slice::from_ref(target),
                CallableTargetResolution::Ambiguous(targets)
                | CallableTargetResolution::Unproven(targets)
                | CallableTargetResolution::ExceededBudget(targets) => targets,
                CallableTargetResolution::Unknown | CallableTargetResolution::Unsupported => {
                    return vec![self.external_summaries.fingerprint()].into_boxed_slice();
                }
            };
            fingerprints.extend(targets.iter().filter_map(|target| match target {
                CallableTarget::Local(_) => None,
                // An artifact descriptor has not selected an executable body
                // or a locator-keyed summary yet. Keep the whole summary set
                // in the validity key until demand materialization binds it.
                CallableTarget::Artifact(_) => Some(self.external_summaries.fingerprint()),
                CallableTarget::Unmaterialized(locator) | CallableTarget::External(locator) => {
                    self.external_summaries.fingerprint_for(locator)
                }
            }));
        }
        fingerprints.sort_unstable();
        fingerprints.dedup();
        fingerprints.into_boxed_slice()
    }

    pub(crate) fn is_call_input(&self, call: &CallSiteHandle, carrier: ValueFlowCarrierId) -> bool {
        let Some(profile) = self.fallback_profile(call) else {
            return false;
        };
        profile.inputs.binary_search(&carrier).is_ok()
            || self
                .fallback_locations
                .bounded_globals
                .binary_search(&carrier)
                .is_ok()
            || self
                .fallback_locations
                .location_components
                .get(&carrier)
                .is_some_and(|component| {
                    profile
                        .reachable_components
                        .binary_search(component)
                        .is_ok()
                })
    }

    /// The bound external summary that closes one dispatch boundary, with its
    /// actual-to-formal mapping.
    pub fn external_summary_for_boundary(
        &self,
        boundary: &DispatchBoundaryKind,
    ) -> Option<(&SemanticProcedureSummary, SummaryCallBinding<'_>)> {
        let target = boundary.target_locator()?;
        self.external_summaries
            .summary_for_boundary(boundary)
            .map(|(summary, shape)| (summary, SummaryCallBinding::new(target, shape)))
    }

    /// Call-scoped implicit receiver summaries. A step is never inferred from
    /// the final target's locator, which can be shared by adjusted and direct calls.
    pub fn receiver_adjustment_summaries<'a>(
        &'a self,
        call: &CallSiteHandle,
    ) -> impl Iterator<Item = &'a SemanticProcedureSummary> + 'a {
        self.external_summaries
            .receiver_adjustments_for_call(call)
            .iter()
            .map(move |step| {
                self.external_summaries
                    .summary_for(&step.summary_locator())
                    .expect("the summary set validates every admitted adjustment")
            })
    }

    pub fn curated_model_for_call(&self, call: &CallSiteHandle) -> Option<&CuratedCallModel> {
        self.curated_call_models
            .binary_search_by(|candidate| compare_calls(&candidate.call, call))
            .ok()
            .map(|index| &self.curated_call_models[index].model)
    }

    fn summary_port_carrier(
        &self,
        call: &CallSiteHandle,
        port: &SummaryPort,
        actual_to_formal: SummaryCallBinding<'_>,
    ) -> Option<ValueFlowCarrierId> {
        if let SummaryPort::Projected { root, path } = port {
            let value = self.summary_port_value(call, root, actual_to_formal)?;
            let carrier = projected_summary_carrier(
                call,
                ValueFlowCarrier::for_value(value),
                path,
                ValueFlowPlanLimits::default().max_access_path,
            )
            .ok()?;
            return self.carrier_id(&carrier);
        }
        let port = if actual_to_formal.is_receiver_adjustment()
            && matches!(port, SummaryPort::NormalReturn)
        {
            &SummaryPort::Receiver
        } else {
            port
        };
        if matches!(
            port,
            SummaryPort::Receiver | SummaryPort::Capture(_) | SummaryPort::Heap(_)
        ) {
            let binding = self
                .summary_location_bindings
                .binary_search_by(|binding| {
                    compare_calls(&binding.call, call).then_with(|| binding.port.cmp(port))
                })
                .ok()
                .map(|index| &self.summary_location_bindings[index]);
            if let Some(binding) = binding {
                return binding.carrier;
            }
            if !matches!(port, SummaryPort::Receiver) {
                return None;
            }
        }
        let value = self.summary_port_value(call, port, actual_to_formal)?;
        self.carrier_id(&ValueFlowCarrier::for_value(value))
    }

    /// The call's live value for one summary port, whether or not the plan
    /// retains a carrier for it. `None` means the port names no value at this
    /// call at all, so a model port that references it is genuinely unbound.
    fn summary_port_value(
        &self,
        call: &CallSiteHandle,
        port: &SummaryPort,
        actual_to_formal: SummaryCallBinding<'_>,
    ) -> Option<crate::analyzer::semantic::ValueHandle> {
        // A live aggregate is not evidence that its selected component has a
        // retained carrier. Keep missing projected ports genuinely unbound.
        if port.projection().is_some() {
            return None;
        }
        if matches!(port, SummaryPort::Receiver) && !self.receiver_storage_is_available(call) {
            return None;
        }
        call_port_value(
            call,
            port,
            actual_to_formal,
            self.is_resolved_external_constructor(call),
        )
    }

    /// Whether receiver-consuming models have a proven storage binding.
    /// A fresh-result model that never uses the receiver port needs no binding.
    pub fn receiver_storage_is_available(&self, call: &CallSiteHandle) -> bool {
        !self
            .summary_location_bindings
            .binary_search_by(|binding| {
                compare_calls(&binding.call, call)
                    .then_with(|| binding.port.cmp(&SummaryPort::Receiver))
            })
            .ok()
            .is_some_and(|index| self.summary_location_bindings[index].carrier.is_none())
    }

    pub fn is_projected_payload_call(&self, call: &CallSiteHandle) -> bool {
        self.payload_constructor_path(call).is_some()
    }

    pub fn payload_constructor_path(
        &self,
        call: &CallSiteHandle,
    ) -> Option<&crate::analyzer::semantic_model::SummaryEndpointPath> {
        self.payload_calls
            .binary_search_by(|candidate| compare_calls(&candidate.0, call))
            .ok()
            .map(|index| &self.payload_calls[index].1)
    }

    fn is_collection_cell_call(&self, call: &CallSiteHandle) -> bool {
        self.collection_cell_calls
            .binary_search_by(|candidate| compare_calls(candidate, call))
            .is_ok()
    }

    /// Whether `kind` is an override residual of a call bound to a closed
    /// container's cells (#10989).
    ///
    /// The snapshot binds a call only when its dispatch names exactly one
    /// proven external target owned by the container's exact runtime class,
    /// which the closed-container proof read from the allocation's own
    /// constructor, beside at most the "may select an override" arm and the
    /// unenumerated-workspace-implementors arm. Both residuals are about
    /// subclasses of the receiver's static type, so for that exact class
    /// they name no callee: they are closed, carry no transfer, and no
    /// unmodeled-call fallback applies to them.
    fn is_exact_class_residual(&self, call: &CallSiteHandle, kind: &DispatchBoundaryKind) -> bool {
        matches!(
            kind,
            DispatchBoundaryKind::Unresolved | DispatchBoundaryKind::HierarchyUnenumerated
        ) && self.is_collection_cell_call(call)
    }

    /// The model transfers that still apply at `call` (#10989).
    ///
    /// When the snapshot bound the call's collection contract to the closed
    /// container's cells, those cells carry the container's contents across
    /// the call's normal continuation. The model's transfers into or out of
    /// the receiver would collapse every entry back onto the container
    /// object, so they are dropped there; every other transfer, and the
    /// whole exceptional continuation, still applies.
    fn collection_cell_transfers<'t>(
        &self,
        call: &CallSiteHandle,
        kind: IcfgEdgeKind,
        transfers: &'t [SummaryTransfer],
    ) -> std::borrow::Cow<'t, [SummaryTransfer]> {
        if !matches!(kind, IcfgEdgeKind::CallToNormalContinuation)
            || !self.is_collection_cell_call(call)
        {
            return std::borrow::Cow::Borrowed(transfers);
        }
        std::borrow::Cow::Owned(
            transfers
                .iter()
                .filter(|transfer| {
                    !matches!(transfer.input(), SummaryPort::Receiver)
                        && !matches!(transfer.exit().port(), SummaryPort::Receiver)
                })
                .cloned()
                .collect(),
        )
    }

    fn is_resolved_external_call(&self, call: &CallSiteHandle) -> bool {
        self.resolved_external_calls
            .binary_search_by(|candidate| compare_calls(candidate, call))
            .is_ok()
    }

    fn is_resolved_external_constructor(&self, call: &CallSiteHandle) -> bool {
        self.is_resolved_external_call(call)
    }

    /// Whether a dispatch boundary of `call` closes with no authored summary:
    /// a resolved external constructor with a complete exact class identity
    /// but no applicable initializer summary is a resolved no-flow boundary.
    /// The ICFG's full-model check and the composition's covering check both
    /// read this rule.
    pub fn resolved_constructor_boundary(
        &self,
        call: &CallSiteHandle,
        kind: &DispatchBoundaryKind,
    ) -> bool {
        self.is_resolved_external_constructor(call) && closes_as_resolved_constructor(kind)
    }

    fn summary_input_binding(
        &self,
        call: &CallSiteHandle,
        port: &SummaryPort,
        actual_to_formal: SummaryCallBinding<'_>,
    ) -> SummaryInputBinding {
        if let Some(carrier) = self.summary_port_carrier(call, port, actual_to_formal) {
            return SummaryInputBinding::Carrier(carrier);
        }
        if call.procedure().semantics().call_site(call.id()).is_none() {
            return SummaryInputBinding::Unbound;
        }
        if self.is_resolved_external_call(call)
            && let SummaryPort::Parameter(formal) = port
            && actual_to_formal.omits_formal(call, *formal)
        {
            return SummaryInputBinding::OmittedArgument;
        }
        let value_kind = match port {
            SummaryPort::Parameter(formal) => actual_to_formal
                .parameter_value(call, *formal)
                .and_then(|value| call.procedure().semantics().value(value))
                .map(|value| &value.kind),
            _ => None,
        };
        if carrierless_summary_input_is_vacuous(port, value_kind) {
            SummaryInputBinding::VacuousConstant
        } else if self
            .summary_port_value(call, port, actual_to_formal)
            .is_some()
        {
            SummaryInputBinding::CarrierlessValue
        } else {
            SummaryInputBinding::Unbound
        }
    }

    pub(crate) fn visit_boundary_transfers(
        &self,
        call: &CallSiteHandle,
        boundary: Option<&DispatchBoundaryKind>,
        kind: IcfgEdgeKind,
        caller_conversion_may_run_user_code: bool,
        input: ValueFlowCarrierId,
        mut visitor: impl FnMut(BoundBoundaryTransfer) -> bool,
    ) -> BoundaryTransferApplication {
        // Apply each implicit call with the same interpreter as an ordinary
        // external call. Its declared same-object result binds to the owned
        // receiver's port. No propagation rule is synthesized for Identity.
        // The resulting self-transfer need not be emitted a second time: it
        // denotes this exact input carrier and has no label effects.
        for summary in self.receiver_adjustment_summaries(call) {
            let binding = SummaryCallBinding::receiver_adjustment();
            let receiver = self.summary_port_carrier(call, &SummaryPort::Receiver, binding);
            let mut applied = receiver != Some(input);
            let mut same_carrier = true;
            let result = self.visit_modeled_transfers(
                call,
                IcfgEdgeKind::CallToNormalContinuation,
                input,
                summary.transfers(),
                summary.effects(),
                binding,
                summary.completeness().is_complete(),
                |transfer| {
                    same_carrier &= transfer.target == input && transfer.removed_labels.is_empty();
                    applied = true;
                    true
                },
            );
            if !result.complete || !applied || !same_carrier {
                return BoundaryTransferApplication {
                    modeled: false,
                    complete: false,
                    abstained: true,
                };
            }
        }
        if boundary.is_some_and(|boundary| self.is_exact_class_residual(call, boundary)) {
            return BoundaryTransferApplication {
                modeled: true,
                complete: !caller_conversion_may_run_user_code,
                abstained: false,
            };
        }
        if let Some((summary, actual_to_formal)) =
            boundary.and_then(|boundary| self.external_summary_for_boundary(boundary))
        {
            let transfers = self.collection_cell_transfers(call, kind, summary.transfers());
            return self.visit_modeled_transfers(
                call,
                kind,
                input,
                &transfers,
                summary.effects(),
                actual_to_formal,
                summary.completeness().is_complete()
                    && !caller_conversion_may_run_user_code
                    && (matches!(
                        summary.key().identity().origin(),
                        SummaryOrigin::External(_)
                    ) && boundary
                        .and_then(Self::authored_dispatch_target)
                        .is_some_and(|target| {
                            self.authored_target_closure(call, &OracleCallContext::empty(), target)
                                .is_some()
                        })
                        || summary.transfers().iter().all(|transfer| {
                            summary_evidence_is_proven_complete(transfer.evidence())
                        })),
                |mut transfer| {
                    transfer.model_fingerprint = Some(summary.key().fingerprint());
                    transfer.proven_complete &= !caller_conversion_may_run_user_code;
                    transfer.authored_complete = !caller_conversion_may_run_user_code
                        && matches!(
                            summary.key().identity().origin(),
                            SummaryOrigin::External(_)
                        )
                        && summary.completeness().is_complete()
                        && self.model_is_fully_bindable(
                            call,
                            summary.transfers(),
                            SummaryProofRequirement::AcceptAuthoredComplete,
                            actual_to_formal,
                        );
                    visitor(transfer)
                },
            );
        }
        if let Some(model) = self.curated_model_for_call(call) {
            let transfers = self.collection_cell_transfers(call, kind, model.transfers());
            return self.visit_modeled_transfers(
                call,
                kind,
                input,
                &transfers,
                model.effects(),
                SummaryCallBinding::default(),
                !caller_conversion_may_run_user_code,
                |mut transfer| {
                    transfer.model_fingerprint = Some(model.fingerprint().digest());
                    transfer.proven_complete &= !caller_conversion_may_run_user_code;
                    transfer.authored_complete &= !caller_conversion_may_run_user_code;
                    visitor(transfer)
                },
            );
        }

        // A call this plan bound is modeled by its call/return rules; the
        // caller-side continuation edge preserves unrelated facts as identity
        // (#1952). Neither the paranoid fallback smear nor the require-model
        // abstention applies to it.
        if boundary.is_none() && self.has_binding_for_call(call) {
            return BoundaryTransferApplication {
                modeled: true,
                complete: !caller_conversion_may_run_user_code,
                abstained: false,
            };
        }
        let is_input = self.is_call_input(call, input);
        if self.unmodeled_call_behavior == UnmodeledCallBehavior::Paranoid && is_input {
            self.visit_fallback_outputs(call, kind, |target| {
                visitor(BoundBoundaryTransfer {
                    target,
                    model_fingerprint: None,
                    proven_complete: false,
                    authored_complete: false,
                    removed_labels: Vec::new(),
                })
            });
        }
        BoundaryTransferApplication {
            modeled: false,
            complete: false,
            abstained: self.unmodeled_call_behavior == UnmodeledCallBehavior::RequireModel
                && is_input,
        }
    }

    /// Compose one call's modeled transfers from an active incoming carrier.
    /// Each carrier retains the labels removed on every path reaching it:
    /// labels accumulate by union along an edge and intersect where paths
    /// converge. Iterate to a fixed point before emitting transfers, so a
    /// label survives whenever any path preserves it, including through
    /// cycles. Then visit each transfer with a reached input exactly once.
    #[allow(clippy::too_many_arguments)]
    fn visit_modeled_transfers<'a>(
        &'a self,
        call: &CallSiteHandle,
        kind: IcfgEdgeKind,
        input: ValueFlowCarrierId,
        transfers: &'a [SummaryTransfer],
        effects: &'a [SummaryEffect],
        actual_to_formal: SummaryCallBinding<'_>,
        mut complete: bool,
        mut visitor: impl FnMut(BoundBoundaryTransfer) -> bool,
    ) -> BoundaryTransferApplication {
        let exit = match kind {
            IcfgEdgeKind::CallToNormalContinuation => SummaryExitKind::Normal,
            IcfgEdgeKind::CallToExceptionalContinuation => SummaryExitKind::Exceptional,
            _ => {
                return BoundaryTransferApplication {
                    modeled: false,
                    complete: false,
                    abstained: false,
                };
            }
        };

        // Resolve every relevant transfer's static binding once, up front.
        // `summary_input_binding`/`summary_port_carrier` read only this call
        // site's own live value slots -- never which carrier this invocation
        // started from -- so nothing about the composition below changes
        // their answer. This also settles `complete` for every transfer
        // exactly once, unconditionally (matching the pre-fix behavior for
        // `VacuousConstant`/`Unbound`/an unbound output port), rather than
        // interleaving it with firing: `complete` is not read by any current
        // caller (only `.abstained` is), so decoupling it from the
        // composition loop below is a deliberate simplification, not a
        // behavior this function's callers depend on.
        // Consuming a known component through a whole input requires a closed
        // binding. Raw authored transfer evidence alone does not close a call.
        let component_binding_complete = complete;
        let mut carrier_bound: Vec<(ValueFlowCarrierId, ValueFlowCarrierId, &'a SummaryTransfer)> =
            Vec::new();
        for transfer in transfers
            .iter()
            .filter(|transfer| transfer.exit().kind() == exit)
        {
            match self.summary_input_binding(call, transfer.input(), actual_to_formal) {
                SummaryInputBinding::Carrier(source) => {
                    match self.summary_port_carrier(call, transfer.exit().port(), actual_to_formal)
                    {
                        Some(target) => {
                            complete &= summary_evidence_is_proven_complete(transfer.evidence());
                            carrier_bound.push((source, target, transfer));
                            if self.endpoint_projections {
                                for (index, candidate) in self.carriers.iter().enumerate() {
                                    let candidate_id = ValueFlowCarrierId::try_from_index(index)
                                        .expect("retained carrier IDs fit u32");
                                    if candidate_id == source {
                                        continue;
                                    }
                                    // Whole-input consumption is per transfer. A
                                    // projected sibling must not inherit a tainted
                                    // aggregate manufactured from another component.
                                    if component_binding_complete
                                        && source != target
                                        && transfer.input().projection().is_none()
                                        && let (Ok(parent), ValueFlowCarrier::Location(child)) = (
                                            carrier_location(&self.carriers[source.index()], ValueFlowPlanLimits::default().max_access_path), candidate)
                                        && crate::analyzer::semantic::partial_flow::fixpoint::exact_location_covers_read(&parent, child)
                                    {
                                        carrier_bound.push((candidate_id, target, transfer));
                                    }
                                    if transfer.preserves_member_contents()
                                        && let Some(projected) = substitute_carrier_prefix(
                                            candidate,
                                            &self.carriers[source.index()],
                                            &self.carriers[target.index()],
                                            ValueFlowPlanLimits::default().max_access_path,
                                        )
                                        .ok()
                                        .flatten()
                                        .and_then(|projected| self.carrier_id(&projected))
                                    {
                                        carrier_bound.push((candidate_id, projected, transfer));
                                    }
                                }
                            }
                        }
                        None => complete = false,
                    }
                }
                SummaryInputBinding::VacuousConstant | SummaryInputBinding::OmittedArgument => {
                    complete &= summary_evidence_is_proven_complete(transfer.evidence());
                }
                // A live value without a carrier cannot receive a fact through
                // this transfer either, so it is incomplete for this plan just
                // like a genuinely unbound port. `model_is_fully_bindable`
                // distinguishes the two; the solve only needs the shared
                // incomplete answer.
                SummaryInputBinding::CarrierlessValue | SummaryInputBinding::Unbound => {
                    complete = false
                }
            }
        }

        let mut reached: Vec<(ValueFlowCarrierId, Vec<Box<str>>)> = vec![(input, Vec::new())];
        loop {
            let mut progressed = false;
            for (source, target, transfer) in &carrier_bound {
                let Some(mut candidate) = reached
                    .iter()
                    .find(|(carrier, _)| carrier == source)
                    .map(|(_, labels)| labels.clone())
                else {
                    continue;
                };
                candidate.extend(
                    sanitize_removed_labels(effects, transfer.input(), transfer.exit().port())
                        .iter()
                        .cloned(),
                );
                candidate.sort_unstable();
                candidate.dedup();
                if let Some((_, labels)) = reached.iter_mut().find(|(carrier, _)| carrier == target)
                {
                    let previous_len = labels.len();
                    labels.retain(|label| candidate.binary_search(label).is_ok());
                    progressed |= labels.len() != previous_len;
                } else {
                    reached.push((*target, candidate));
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        for (source, target, transfer) in &carrier_bound {
            let Some(mut removed_labels) = reached
                .iter()
                .find(|(carrier, _)| carrier == source)
                .map(|(_, labels)| labels.clone())
            else {
                continue;
            };
            removed_labels.extend(
                sanitize_removed_labels(effects, transfer.input(), transfer.exit().port())
                    .iter()
                    .cloned(),
            );
            removed_labels.sort_unstable();
            removed_labels.dedup();
            if !visitor(BoundBoundaryTransfer {
                target: *target,
                model_fingerprint: None,
                proven_complete: summary_evidence_is_proven_complete(transfer.evidence()),
                authored_complete: false,
                removed_labels,
            }) {
                break;
            }
        }

        BoundaryTransferApplication {
            modeled: true,
            complete,
            abstained: false,
        }
    }

    fn visit_fallback_outputs(
        &self,
        call: &CallSiteHandle,
        kind: IcfgEdgeKind,
        mut visitor: impl FnMut(ValueFlowCarrierId) -> bool,
    ) {
        let Some(profile) = self.fallback_profile(call) else {
            return;
        };
        for target in self.fallback_locations.bounded_globals.iter().copied() {
            if !visitor(target) {
                return;
            }
        }
        for component in &profile.reachable_components {
            if let Some(targets) = self.fallback_locations.by_component.get(component) {
                for target in targets.iter().copied() {
                    if !visitor(target) {
                        return;
                    }
                }
            }
        }
        let result = match kind {
            IcfgEdgeKind::CallToNormalContinuation => profile.normal_output,
            IcfgEdgeKind::CallToExceptionalContinuation => profile.exceptional_output,
            _ => None,
        };
        if let Some(result) = result {
            let already_emitted = self
                .fallback_locations
                .bounded_globals
                .binary_search(&result)
                .is_ok()
                || profile.reachable_components.iter().any(|component| {
                    self.fallback_locations
                        .by_component
                        .get(component)
                        .is_some_and(|targets| targets.binary_search(&result).is_ok())
                });
            if !already_emitted {
                let _ = visitor(result);
            }
        }
    }

    fn fallback_profile(&self, call: &CallSiteHandle) -> Option<&CallFallbackProfile> {
        self.fallback_profiles
            .binary_search_by(|profile| compare_calls(&profile.call, call))
            .ok()
            .map(|index| &self.fallback_profiles[index])
    }

    pub(crate) fn is_callee_port(
        &self,
        carrier: ValueFlowCarrierId,
        callee: &ProcedureHandle,
    ) -> bool {
        matches!(self.carrier(carrier), Some(ValueFlowCarrier::Port(port)) if port.procedure() == callee)
    }

    /// Whether `carrier` is the callee-owned saved value for a default
    /// argument. A default value is evaluated at definition time and cannot
    /// be reconstructed as a caller-side preimage at a call edge. The flow
    /// clients consume its entry source directly when the binding selects it.
    pub(crate) fn is_default_argument_carrier(
        &self,
        carrier: ValueFlowCarrierId,
        callee: &ProcedureHandle,
    ) -> bool {
        let Some(ValueFlowCarrier::Value(value)) = self.carrier(carrier) else {
            return false;
        };
        value.procedure().durable_key() == callee.durable_key()
            && value
                .procedure()
                .semantics()
                .value(value.id())
                .is_some_and(|value| {
                    matches!(value.kind, SemanticValueKind::DefaultArgument { .. })
                })
    }

    pub fn source(&self, id: ValueFlowSourceId) -> Option<&ValueFlowSourceSpec> {
        self.sources.get(id.index()).map(|source| &source.spec)
    }

    pub fn sources(
        &self,
    ) -> impl ExactSizeIterator<Item = (ValueFlowSourceId, &ValueFlowSourceSpec)> {
        self.sources.iter().map(|source| (source.id, &source.spec))
    }

    pub fn sink(&self, id: ValueFlowSinkId) -> Option<&ValueFlowSinkSpec> {
        self.sinks.get(id.index()).map(|sink| &sink.spec)
    }

    pub fn sinks(&self) -> impl ExactSizeIterator<Item = (ValueFlowSinkId, &ValueFlowSinkSpec)> {
        self.sinks.iter().map(|sink| (sink.id, &sink.spec))
    }

    /// Conservative fan-out inputs for a bounded forward estimate.
    ///
    /// The estimate counts every retained local and call transfer relation,
    /// fallback profile, and bound source once.  It is intentionally a cheap
    /// upper-bound proxy; the snapshot reachability walk supplies the graph
    /// topology separately.
    pub(crate) fn forward_transfer_fanout_estimate(&self) -> usize {
        self.local_rules
            .len()
            .saturating_add(self.call_rules.len())
            .saturating_add(self.fallback_profiles.len())
            .saturating_add(self.sources.len())
    }

    /// Conservative fan-out inputs for a bounded backward estimate.
    ///
    /// Reverse transfer uses the same retained relations but starts from
    /// bound sinks, so sink bindings are counted independently of sources.
    pub(crate) fn backward_transfer_fanout_estimate(&self) -> usize {
        self.local_rules
            .len()
            .saturating_add(self.call_rules.len())
            .saturating_add(self.fallback_profiles.len())
            .saturating_add(self.sinks.len())
    }

    /// Whether a constant branch condition proves this point cannot execute.
    ///
    /// Gating the three point-keyed accessors below on this is what makes the
    /// exclusion total: no source produces at the point, no sink observes
    /// there, no local rule propagates through it, and both flow clients
    /// therefore lose the fact at the dead point rather than at some later
    /// place each would have to remember to check (#2443 slice 2).
    fn point_is_infeasible(&self, point: &ProgramPointHandle) -> bool {
        self.infeasible_points
            .iter()
            .find(|(procedure, _)| procedure == point.procedure())
            .is_some_and(|(_, points)| points.binary_search(&point.id()).is_ok())
    }

    pub(crate) fn local_rules_at(
        &self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = &LocalFlowRule> {
        let feasible = !self.point_is_infeasible(point);
        self.local_rule_point_index
            .by_point
            .get(point)
            .into_iter()
            .flatten()
            .filter(move |_| feasible)
            .map(move |index| &self.local_rules[*index])
    }

    pub(crate) fn source_list(&self, id: ValueFlowSourceListId) -> &[ValueFlowSourceId] {
        &self.source_lists[id.index()]
    }

    fn public_source_list_keys(&self, id: ValueFlowSourceListId) -> Vec<StableDigest> {
        let mut keys = self
            .source_list(id)
            .iter()
            .map(|id| public_event_key(self.sources[id.index()].spec.key()))
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }

    fn source_list_keys(&self, id: ValueFlowSourceListId) -> Vec<&ValueFlowEventKey> {
        let mut keys = self
            .source_list(id)
            .iter()
            .map(|id| self.sources[id.index()].spec.key())
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }

    pub(crate) fn edge_kills(
        &self,
        point: &ProgramPointHandle,
        target: ProgramPointId,
        kind: ControlEdgeKind,
    ) -> &[BoundValueFlowEdgeKill] {
        self.edge_kill_index
            .by_edge
            .get(&EdgeKillKey {
                point: point.clone(),
                target,
                kind,
            })
            .map_or(&[], Box::as_ref)
    }

    pub(crate) fn edge_kill_label_sets(&self) -> impl Iterator<Item = &TaintClassSet> {
        self.edge_kills
            .iter()
            .filter_map(|kill| kill.labels.as_ref())
    }

    /// Whether the forward-only client is required because propagation
    /// depends on the incoming source identity. Conditional sources have the
    /// same restriction as source-selective edge kills: the backward client
    /// cannot reconstruct their activation from a demand alone.
    pub(crate) fn has_edge_kills(&self) -> bool {
        !self.edge_kills.is_empty()
            || self
                .sources
                .iter()
                .any(|source| source.spec.activation_triggers().is_some())
    }

    pub(crate) fn local_rule_views(
        &self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = LocalRuleView> {
        self.local_rules_at(point).map(local_rule_view)
    }

    /// Return every local rule at `point` in reverse event order. A backward
    /// client must use this when a rule's source becomes the demanded carrier,
    /// because the next preimage may be produced by a different target.
    pub(crate) fn local_rule_views_reverse_at(
        &self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = LocalRuleView> {
        let feasible = !self.point_is_infeasible(point);
        self.local_rule_point_index
            .by_point
            .get(point)
            .into_iter()
            .flatten()
            .rev()
            .filter(move |_| feasible)
            .map(move |index| local_rule_view(&self.local_rules[*index]))
    }

    pub(crate) fn has_policy_local_rule(
        &self,
        point: &ProgramPointHandle,
        source: ValueFlowCarrierId,
        target: ValueFlowCarrierId,
    ) -> bool {
        self.local_rules_at(point)
            .any(|rule| rule.policy_local && rule.source == source && rule.target == target)
    }

    pub(crate) fn has_contextual_bindings(&self) -> bool {
        self.contextual_bindings
    }

    pub(crate) fn call_rules_in_context<'a>(
        &'a self,
        call: &'a CallSiteHandle,
        callee: &'a ProcedureHandle,
        kind: CallFlowRuleKind,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = &'a CallFlowRule> + 'a {
        let contextual = self.has_contextual_bindings();
        self.call_rules.iter().filter(move |rule| {
            &rule.call == call
                && &rule.callee == callee
                && rule.kind == kind
                && (!contextual || context == Some(&rule.context))
        })
    }

    pub(crate) fn call_targets_in_context<'a>(
        &'a self,
        call: &'a CallSiteHandle,
        callee: &'a ProcedureHandle,
        source: ValueFlowCarrierId,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = (ValueFlowCarrierId, bool)> + 'a {
        self.call_rules_from_source_in_context(
            call,
            callee,
            CallFlowRuleKind::Call,
            source,
            context,
        )
        .map(rule_target)
    }

    pub(crate) fn normal_return_targets_in_context<'a>(
        &'a self,
        call: &'a CallSiteHandle,
        callee: &'a ProcedureHandle,
        source: ValueFlowCarrierId,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = (ValueFlowCarrierId, bool)> + 'a {
        self.call_rules_from_source_in_context(
            call,
            callee,
            CallFlowRuleKind::NormalReturn,
            source,
            context,
        )
        .map(rule_target)
    }

    pub(crate) fn exceptional_return_targets_in_context<'a>(
        &'a self,
        call: &'a CallSiteHandle,
        callee: &'a ProcedureHandle,
        source: ValueFlowCarrierId,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = (ValueFlowCarrierId, bool)> + 'a {
        self.call_rules_from_source_in_context(
            call,
            callee,
            CallFlowRuleKind::ExceptionalReturn,
            source,
            context,
        )
        .map(rule_target)
    }

    pub(crate) fn call_rules_from_source_in_context<'a>(
        &'a self,
        call: &'a CallSiteHandle,
        callee: &'a ProcedureHandle,
        kind: CallFlowRuleKind,
        source: ValueFlowCarrierId,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = &'a CallFlowRule> + 'a {
        self.call_rules_in_context(call, callee, kind, context)
            .filter(move |rule| rule.source == source)
    }

    /// Return call-boundary rules whose target is `target`. Entries retain the
    /// canonical source order for one call, callee, and rule kind.
    pub(crate) fn call_rules_to_target<'a>(
        &'a self,
        call: &CallSiteHandle,
        callee: &ProcedureHandle,
        kind: CallFlowRuleKind,
        target: ValueFlowCarrierId,
    ) -> impl Iterator<Item = &'a CallFlowRule> + 'a {
        self.call_rules_to_target_in_context(call, callee, kind, target, None)
    }

    pub(crate) fn call_rules_to_target_in_context<'a>(
        &'a self,
        call: &CallSiteHandle,
        callee: &ProcedureHandle,
        kind: CallFlowRuleKind,
        target: ValueFlowCarrierId,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = &'a CallFlowRule> + 'a {
        let contextual = self.has_contextual_bindings();
        let key = CallRuleTargetKey {
            call: call.clone(),
            callee: callee.clone(),
            kind,
            target,
        };
        self.call_rule_reverse_index
            .by_target
            .get(&key)
            .into_iter()
            .flatten()
            .map(move |index| &self.call_rules[*index])
            .filter(move |rule| !contextual || context == Some(&rule.context))
    }

    pub(crate) fn sources_at<'a>(
        &'a self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> impl Iterator<Item = &'a BoundValueFlowSource> + 'a {
        let feasible = !self.point_is_infeasible(point);
        let key = ObservationKey {
            point: point.clone(),
            phase,
        };
        indexed_entries(
            &self.sources,
            self.source_index.by_point_phase.get(&key).map(Box::as_ref),
            feasible,
        )
    }

    pub(crate) fn source_bindings_at(
        &self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> impl Iterator<Item = (ValueFlowSourceId, ValueFlowCarrierId)> {
        self.sources_at(point, phase).flat_map(|source| {
            self.source_carriers(source.carrier)
                .map(move |carrier| (source.id, carrier))
        })
    }

    /// Introduce aggregate source facts at the known exact descendant paths.
    /// This is the existing field-read rule (`exact_location_covers_read`),
    /// applied at source introduction so later strong updates can kill a child
    /// without a stale parent fact resurrecting it at a projected model read.
    pub(crate) fn source_carriers(
        &self,
        source: ValueFlowCarrierId,
    ) -> impl Iterator<Item = ValueFlowCarrierId> + '_ {
        let aggregate = self
            .endpoint_projections
            .then(|| {
                carrier_location(
                    &self.carriers[source.index()],
                    ValueFlowPlanLimits::default().max_access_path,
                )
                .ok()
            })
            .flatten();
        std::iter::once(source).chain(aggregate.into_iter().flat_map(move |parent| {
            self.carriers.iter().enumerate().filter_map(move |(index, candidate)| {
                let ValueFlowCarrier::Location(child) = candidate else { return None; };
                let id = ValueFlowCarrierId::try_from_index(index).expect("retained carrier IDs fit u32");
                (id != source && crate::analyzer::semantic::partial_flow::fixpoint::exact_location_covers_read(&parent, child)).then_some(id)
            })
        }))
    }

    pub(crate) fn sinks_at<'a>(
        &'a self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> impl Iterator<Item = &'a BoundValueFlowSink> + 'a {
        let feasible = !self.point_is_infeasible(point);
        let key = ObservationKey {
            point: point.clone(),
            phase,
        };
        indexed_entries(
            &self.sinks,
            self.sink_index.by_point_phase.get(&key).map(Box::as_ref),
            feasible,
        )
    }

    pub(crate) fn sink_bindings_at(
        &self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> impl Iterator<Item = (ValueFlowSinkId, ValueFlowCarrierId)> {
        self.sinks_at(point, phase)
            .map(|sink| (sink.id, sink.carrier))
    }
}

/// The caller-side argument index a callee formal binds, through the summary's
/// actual-to-formal mapping when it has one.
pub fn actual_argument_index_for_formal(
    formal: u32,
    actual_to_formal: Option<&[u32]>,
) -> Option<usize> {
    match actual_to_formal {
        Some(mapping) => mapping
            .iter()
            .position(|mapped_formal| *mapped_formal == formal),
        None => usize::try_from(formal).ok(),
    }
}

fn carrierless_summary_input_is_vacuous(
    port: &SummaryPort,
    value_kind: Option<&SemanticValueKind>,
) -> bool {
    matches!(port, SummaryPort::Parameter(_))
        && matches!(value_kind, Some(SemanticValueKind::Constant))
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;
    use std::hash::Hasher;

    use crate::analyzer::semantic::{
        CancellationToken, OracleCallContext, SemanticBudget, SemanticRequest, TransferKind,
        TransferOperation, ValueFlowOracle,
    };
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::value_flow::ValueFlowEventKind;

    use super::*;
    use crate::inline_project::InlineTestProject;

    // The full-plan Hash contract still has byte-trace callers. This helper
    // does not implement StableDigestInput and never enters production identity.
    #[derive(Default)]
    struct HashTrace(Vec<u8>);

    impl Hasher for HashTrace {
        fn finish(&self) -> u64 {
            0
        }

        fn write(&mut self, bytes: &[u8]) {
            self.0.extend_from_slice(bytes);
        }
    }

    fn propagation_hash_trace(plan: &ValueFlowPlan) -> StableDigest {
        plan.propagation_semantics_digest()
    }

    #[test]
    fn lexical_ownership_preserves_existing_procedure_digest_encoding() {
        use crate::analyzer::semantic::{
            ProcedureInterpretation, SemanticArtifact, SourceMappingId, SourceMappingKind,
        };

        // Freeze the pre-lexical byte format independently of the new authority.
        // This identity contract covers each existing base and macro body below.
        let existing_digest = |procedure: &ProcedureHandle| {
            stable_digest(b"bifrost.value-flow.procedure-input.v1", |digest| {
                digest.push(procedure.artifact().key().fingerprint().as_bytes());
                digest.push(procedure.artifact().materialization_id().as_bytes());
                digest.push(&procedure.id().get().to_le_bytes());
                digest.push(match procedure.interpretation() {
                    ProcedureInterpretation::Base => b"base",
                    ProcedureInterpretation::CandidateAlternate => b"candidate_alternate",
                    ProcedureInterpretation::ExecutableAlternate => b"executable_alternate",
                });
                digest.push(stable_locator_digest(procedure.semantics().locator()).as_bytes());
                match procedure.interpretation() {
                    ProcedureInterpretation::Base => digest.push(b"base_materialization"),
                    ProcedureInterpretation::CandidateAlternate => {
                        digest.push(b"alternate_materialization");
                        digest.push(
                            procedure
                                .artifact()
                                .procedure(procedure.id())
                                .unwrap()
                                .candidate_macro_alternate_materialization_id()
                                .unwrap()
                                .as_bytes(),
                        );
                    }
                    ProcedureInterpretation::ExecutableAlternate => {
                        digest.push(b"executable_materialization");
                        digest.push(procedure.semantics().parts_materialization_id().as_bytes());
                    }
                }
            })
        };
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "lib.rs",
                r#"
pub fn plain(x: i32) -> i32 { x }
pub fn macro_only(x: i32) { log::info!("{}", x); }
pub fn mixed(x: i32) -> i32 { log::info!("{}", x); plain(x) }
pub fn glob_only() {}
"#,
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("lib.rs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        // Ordinary materialization decodes base rows. Prepare the actual
        // stored macro bodies through their existing query-owned boundary.
        for procedure in artifact.procedures() {
            let base = artifact.procedure_handle(procedure.id()).unwrap();
            assert_eq!(stable_procedure_digest(&base), existing_digest(&base));
        }
        let any_base = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let artifact = workspace
            .stored_candidate_macro_artifact(
                &any_base,
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .unwrap()
            .as_ref()
            .unwrap()
            .artifact
            .clone();
        let mut macro_bodies = 0;
        for procedure in artifact.procedures() {
            let base = artifact.procedure_handle(procedure.id()).unwrap();
            assert_eq!(stable_procedure_digest(&base), existing_digest(&base));
            if procedure.candidate_macro_alternate().is_some() {
                macro_bodies += 1;
                let alternate = artifact.candidate_alternate_handle(procedure.id()).unwrap();
                assert_eq!(
                    stable_procedure_digest(&alternate),
                    existing_digest(&alternate)
                );
            }
        }
        assert_eq!(
            macro_bodies, 2,
            "macro-only and mixed-call bodies are both pinned"
        );
        let mixed = brokk_bifrost_analysis::test_support::procedure_named(&artifact, "mixed");
        assert!(
            mixed.call_sites().len() > 1,
            "the mixed case retains an ordinary call"
        );

        let target = brokk_bifrost_analysis::test_support::procedure_named(&artifact, "glob_only");
        let mut parts = brokk_bifrost_analysis::test_support::minimal_semantic_procedure(
            target.id(),
            target.locator().clone(),
            target.kind(),
        );
        parts.properties = target.properties();
        parts.lexical_parent = target.lexical_parent();
        parts.source_mappings[0].kind = SourceMappingKind::Synthetic;
        let census = crate::analyzer::semantic::ir::measure_procedure_work(&parts);
        let projected = Arc::new(
            SemanticArtifact::try_lexical_ownership_projection(
                artifact.clone(),
                parts,
                census,
                &mut SemanticBudget::default(),
                &cancellation,
            )
            .unwrap(),
        );
        let base = projected.procedure_handle(target.id()).unwrap();
        let lexical = projected.candidate_alternate_handle(target.id()).unwrap();
        assert!(
            projected
                .procedure(target.id())
                .unwrap()
                .candidate_macro_alternate()
                .is_none()
        );
        assert!(
            projected
                .procedure(target.id())
                .unwrap()
                .executable_alternate()
                .is_none()
        );
        assert_eq!(
            lexical
                .semantics()
                .source_mapping(SourceMappingId::new(0))
                .unwrap()
                .kind,
            SourceMappingKind::Synthetic,
            "the handle must select its lexical body, not the base"
        );
        assert_ne!(
            lexical.semantics().parts_materialization_id(),
            base.semantics().parts_materialization_id()
        );
        assert_ne!(
            stable_procedure_digest(&lexical),
            stable_procedure_digest(&base)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9947: a source-limit refusal during gap discharge left the snapshot unmarked"
    )]
    fn execution_marker_survives_gap_discharge_source_limit() {
        let source = "pub fn run(value: Option<()>) -> Option<()> { value?; None }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"marker\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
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
                    == Some("run")
            })
            .expect("fixture declares run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");

        for (limit, marked) in [(1, true), (100000, false)] {
            let mut limits = SemanticBudget::default().limits();
            limits.source_bytes = limit;
            let mut budget = SemanticBudget::new(limits).expect("positive limits");
            let outcome = workspace
                .semantic_oracle_provider()
                .procedure_relations(
                    &root,
                    &OracleCallContext::empty(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("projection");
            let snapshot = outcome.available_value().expect("outer snapshot survives");
            assert_eq!(snapshot.is_execution_dependent(), marked, "limit {limit}");
        }
    }

    #[test]
    fn execution_marker_survives_nested_budget_stop() {
        let source = "package fixture\nfunc helper(input string) string { return input }\nfunc run(input string) string { return helper(input) }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("flow.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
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
                    == Some("run")
            })
            .expect("fixture declares run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");

        for (limit, marked) in [(1, true), (100000, false)] {
            let mut limits = SemanticBudget::default().limits();
            limits.nested_entries = limit;
            let mut budget = SemanticBudget::new(limits).expect("positive limits");
            let outcome = workspace
                .semantic_oracle_provider()
                .procedure_relations(
                    &root,
                    &OracleCallContext::empty(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("projection");
            let snapshot = outcome.available_value().expect("outer snapshot survives");
            assert_eq!(snapshot.is_execution_dependent(), marked, "limit {limit}");
            assert_eq!(
                matches!(
                    SemanticInputStatus::from_outcome(&outcome),
                    SemanticInputStatus::Complete
                ),
                !marked,
                "limit {limit}"
            );
        }
    }

    #[test]
    fn execution_marker_does_not_change_plan_bytes() {
        let source = "package fixture\nfunc run(input string) string { return input }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("flow.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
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
                    == Some("run")
            })
            .expect("fixture declares run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");

        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture value-flow snapshot materializes");
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome
            .available_value()
            .cloned()
            .expect("fixture value-flow snapshot remains available");
        assert!(
            !snapshot.is_execution_dependent(),
            "fixture must start unmarked"
        );
        let mut marked = snapshot.clone();
        marked.mark_execution_dependent();
        assert_ne!(snapshot, marked);
        let build = |snapshot| {
            ValueFlowPlan::try_new(
                root.clone(),
                vec![ValueFlowInput::new(snapshot, status)],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .expect("fixture plan")
        };
        let clear = build(snapshot);
        let marked = build(marked);
        let bytes = |plan: &ValueFlowPlan| {
            let mut trace = HashTrace::default();
            plan.hash(&mut trace);
            trace.0
        };
        assert_eq!(bytes(&clear), bytes(&marked));
        assert_eq!(
            propagation_hash_trace(&clear),
            propagation_hash_trace(&marked)
        );
        assert_eq!(clear.public_fingerprint(), marked.public_fingerprint());
    }

    #[test]
    #[hardwon("07c087e1d31d: summarized projection composition silently truncated selectors")]
    fn summarized_projection_composition_reports_path_limit() {
        let plan = value_flow_plan_from_source(
            "package fixture\nfunc run(input string) string { return input }\n",
        );
        let base = plan
            .carriers()
            .iter()
            .find(|carrier| !matches!(carrier, ValueFlowCarrier::Location(_)))
            .expect("the fixture has a root carrier");
        let element = AccessSelector::Index(IndexSelector::Any);
        let summarized = project_carrier(base, std::slice::from_ref(&element), 2).unwrap();
        let within_limit = project_carrier(&summarized, std::slice::from_ref(&element), 2).unwrap();
        let ValueFlowCarrier::Location(location) = within_limit else {
            panic!("a projected carrier is a location");
        };
        assert_eq!(location.path().selectors().len(), 2);
        assert_eq!(location.path().tail(), AccessPathTail::Summary);
        assert!(matches!(
            project_carrier(&summarized, &[element.clone(), element], 2),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
    }

    fn value_flow_plan_from_source(source: &str) -> ValueFlowPlan {
        let project = InlineTestProject::with_language(Language::Go)
            .file("flow.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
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
                    == Some("run")
            })
            .expect("fixture declares run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");

        let mut budget = SemanticBudget::default();
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture value-flow snapshot materializes");
        let status = SemanticInputStatus::from_outcome(&outcome);
        let snapshot = outcome
            .available_value()
            .cloned()
            .expect("fixture value-flow snapshot remains available");
        ValueFlowPlan::try_new(
            root,
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("fixture value-flow plan")
    }

    #[test]
    #[hardwon("#12430: fixed-point semantic coverage was mislabeled as a provider failure")]
    fn summary_result_retains_content_gaps_and_real_execution_stops() {
        use crate::analyzer::read_ledger::DerivationExecutionCause;
        use crate::analyzer::semantic::{
            IcfgLimitKind, SemanticBudgetDimension, SemanticBudgetExceeded, SemanticWork,
        };
        use crate::dataflow::{
            SolverTermination, SolverWork, SummaryCoverage, SummaryMetrics, WitnessArena,
            WitnessRetentionLimits,
        };
        use crate::value_flow::{ValueFlowDiscoveryStatus, ValueFlowSummaryResult};

        let mut plan = value_flow_plan_from_source(
            "package fixture\nfunc run(input string) string { return input }\n",
        );
        let point = plan
            .root()
            .point_handle(plan.root().semantics().entry_point())
            .unwrap();
        let semantic_gap = || {
            SummaryBoundary::new(
                point.clone(),
                None,
                SummaryBoundaryKind::Semantic(SemanticInputStatus::Unsupported {
                    capability: SemanticCapability::NormalControlFlow,
                }),
                &OracleCallContext::empty(),
            )
        };
        let solve_result = |plan: &ValueFlowPlan, termination, boundaries| {
            ValueFlowSummaryResult::from_result(
                plan,
                SummaryDataflowResult::from_parts(
                    None,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    SummaryCoverage::from_parts(Vec::new(), Vec::new(), boundaries),
                    termination,
                    SolverWork::default(),
                    SemanticWork::default(),
                    SummaryMetrics::default(),
                    WitnessArena::new(WitnessRetentionLimits::disabled()).into_store(),
                    false,
                    crate::analyzer::reuse_verdict::ReuseVerdict::Content,
                ),
            )
            .unwrap()
        };
        let content = solve_result(&plan, SolverTermination::FixedPoint, vec![semantic_gap()]);
        assert!(!content.is_complete());
        assert_eq!(
            content.discovery_status(),
            ValueFlowDiscoveryStatus::Content
        );
        assert_eq!(content.discovery_status().execution_cause(), None);

        let cancelled = solve_result(&plan, SolverTermination::Cancelled, vec![semantic_gap()]);
        assert_eq!(
            cancelled.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Cancelled)
        );
        let limit = SummaryBoundary::new(
            point.clone(),
            None,
            SummaryBoundaryKind::Limit(IcfgLimitKind::CallDepth),
            &OracleCallContext::empty(),
        );
        let budget = solve_result(
            &plan,
            SolverTermination::FixedPoint,
            vec![semantic_gap(), limit],
        );
        assert_eq!(
            budget.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Budget)
        );

        let solver_budget = solve_result(
            &plan,
            SolverTermination::ExceededBudget(crate::dataflow::SolverBudgetExceeded::new(
                crate::dataflow::SolverBudgetDimension::ReachedStates,
                1,
                2,
                crate::analyzer::reuse_verdict::ReuseVerdict::Content,
            )),
            vec![semantic_gap()],
        );
        assert_eq!(
            solver_budget.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Budget)
        );
        assert!(!solver_budget.is_proven_by_authored_summaries());
        let cancellation_boundary = SummaryBoundary::new(
            point.clone(),
            None,
            SummaryBoundaryKind::Semantic(SemanticInputStatus::Cancelled),
            &OracleCallContext::empty(),
        );
        let mixed_coverage = solve_result(
            &plan,
            SolverTermination::FixedPoint,
            vec![semantic_gap(), cancellation_boundary],
        );
        assert_eq!(
            mixed_coverage.discovery_status().execution_cause(),
            Some(DerivationExecutionCause::Cancelled)
        );

        // Discovery input stops remain operational even when the retained
        // coverage's dominant semantic status is an unsupported capability.
        for (status, expected) in [
            (
                SemanticInputStatus::Cancelled,
                DerivationExecutionCause::Cancelled,
            ),
            (
                SemanticInputStatus::ExceededBudget {
                    exceeded: SemanticBudgetExceeded::new(
                        SemanticBudgetDimension::SourceBytes,
                        1,
                        2,
                    ),
                },
                DerivationExecutionCause::Budget,
            ),
        ] {
            plan.discovery_status = status;
            let stopped = solve_result(&plan, SolverTermination::FixedPoint, vec![semantic_gap()]);
            assert!(!stopped.is_complete());
            assert_eq!(stopped.discovery_status().execution_cause(), Some(expected));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: ICFG union reused an ordinary source ordinal for different phase/carrier observations"
    )]
    fn observation_subgroups_check_all_accumulated_sources_and_sinks() {
        let base = value_flow_plan_from_source(
            "package fixture\nfunc run(input string) string { result := input; return result }\n",
        );
        let point = base
            .root
            .point_handle(base.root.semantics().entry_point())
            .unwrap();
        let port =
            ValueFlowCarrier::Port(ProcedurePortHandle::parameter(base.root.clone(), 0).unwrap());
        let value = ValueFlowCarrier::Value(
            base.root
                .value_handle(
                    base.root
                        .semantics()
                        .values()
                        .iter()
                        .find(|value| matches!(value.kind, SemanticValueKind::Local))
                        .expect("local result")
                        .id,
                )
                .unwrap(),
        );
        let source = |ordinal, phase, carrier| {
            ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Source).unwrap(),
                point.clone(),
                phase,
                carrier,
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
        };
        let build = |sources: Vec<ValueFlowSourceSpec>| {
            base.with_replaced_sources_and_edge_kills(
                sources.into(),
                Vec::new(),
                &HashSet::default(),
                &HashSet::default(),
            )
            .unwrap()
        };
        let a = build(vec![source(
            0,
            ValueFlowObservationPhase::BeforeEffects,
            port.clone(),
        )]);
        let b = build(vec![source(
            12,
            ValueFlowObservationPhase::AfterEffects,
            value.clone(),
        )]);
        let c = build(vec![source(
            12,
            ValueFlowObservationPhase::BeforeEffects,
            port.clone(),
        )]);
        assert!(a.has_same_propagation_semantics(&b));
        assert!(b.has_same_propagation_semantics(&c));
        // A and B are disjoint. C matches A's absence but conflicts with B.
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility(&[&a, &b, &c]),
            vec![vec![0, 1], vec![2]]
        );
        assert!(matches!(
            ValueFlowPlan::union_observations(&[&b, &c]),
            Err(ValueFlowPlanError::DuplicateEventKey)
        ));
        assert!(ValueFlowPlan::union_observations(&[&a, &b]).is_ok());
        // Sink overlap must use exact specs as the existing strict union does.
        let key = ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Sink).unwrap();
        let sink = ValueFlowSinkSpec::new(
            key,
            point,
            ValueFlowObservationPhase::BeforeEffects,
            port,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let mut sink_a = a.clone();
        let mut sink_b = a.clone();
        sink_a.sinks = vec![BoundValueFlowSink {
            id: ValueFlowSinkId::try_from_index(0).unwrap(),
            carrier: a.carrier_id(sink.carrier()).unwrap(),
            spec: sink.clone(),
        }]
        .into_boxed_slice();
        let changed = ValueFlowSinkSpec::new(
            sink.key().clone(),
            sink.point().clone(),
            ValueFlowObservationPhase::AfterEffects,
            sink.carrier().clone(),
            sink.proof().clone(),
            sink.completeness().clone(),
        );
        sink_b.sinks = vec![BoundValueFlowSink {
            spec: changed,
            ..sink_a.sinks[0].clone()
        }]
        .into_boxed_slice();
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility(&[&sink_a, &sink_b]),
            vec![vec![0], vec![1]]
        );
        assert!(matches!(
            ValueFlowPlan::union_observations(&[&sink_a, &sink_b]),
            Err(ValueFlowPlanError::DuplicateEventKey)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: propagation-compatible ICFG batches could inherit another root's selected snapshot gap discharge"
    )]
    fn actual_snapshot_domain_survives_masked_quality_and_plan_rebuilds() {
        use crate::analyzer::semantic::{
            ObservationPhase, SelectedPatternEntry, SourcePosition, SourceSpan, ValueAtPoint,
        };
        let source = "pub struct Pair(pub u8, pub u8); pub fn run(Pair(a, b): Pair) -> u8 { a }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname=\"batch-domain\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let mut request = SemanticRequest::new(&mut budget, &cancellation);
        let outcome = workspace
            .materialize_program_semantics(&project.file("src/lib.rs"), &mut request)
            .unwrap();
        let artifact = outcome.available_value().unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| !procedure.guarded_pattern_projections().is_empty())
            .unwrap();
        let root = artifact.procedure_handle(procedure.id()).unwrap();
        let outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(&root, &OracleCallContext::empty(), &mut request)
            .unwrap();
        let status = SemanticInputStatus::from_outcome(&outcome);
        let base = outcome.available_value().unwrap();
        let candidate = &procedure.guarded_pattern_projections()[0];
        let start = source.find("Pair(a, b)").unwrap() as u32;
        let constructor = SourceSpan::new(
            SourcePosition::new(start, 0, start),
            SourcePosition::new(start + 4, 0, start + 4),
        )
        .unwrap();
        let field = procedure
            .source_mapping(candidate.binder_source)
            .unwrap()
            .locator
            .anchor()
            .span();
        let observation = ValueAtPoint::new(
            root.value_handle(candidate.binder).unwrap(),
            root.point_handle(candidate.point).unwrap(),
            ObservationPhase::AfterEffects,
            OracleCallContext::empty(),
        )
        .unwrap();
        let entry = SelectedPatternEntry::validate(
            observation,
            candidate.ordinal,
            constructor,
            field,
            &[],
            &candidate.path,
        )
        .unwrap();
        let selected = entry.project(base).unwrap();
        // Encode already-retained semantic data without constructing a model
        // admission or source authority in this canonical-input regression.
        let encode_admission = |admission_reads, base_reads| {
            let input = StableSelectedEntryInput {
                base,
                base_status: status,
                certificate: &entry,
                admission_reads,
                base_reads,
            };
            let mut output = CanonicalInput::default();
            input.write_stable_input(&mut output);
            output.0
        };
        let reads = brokk_bifrost_analysis::analyzer::read_ledger::ReadSetDigest::from_digest(
            StableDigest::sha256(b"recorded admission reads"),
        );
        let base_reads = brokk_bifrost_analysis::analyzer::read_ledger::ReadSetDigest::from_digest(
            StableDigest::sha256(b"recorded base reads"),
        );
        let changed = brokk_bifrost_analysis::analyzer::read_ledger::ReadSetDigest::from_digest(
            StableDigest::sha256(b"changed dependency"),
        );
        let encoded = encode_admission(reads, base_reads);
        assert_eq!(encoded, encode_admission(reads, base_reads));
        assert_ne!(encoded, encode_admission(changed, base_reads));
        assert_ne!(encoded, encode_admission(reads, changed));
        let other = &procedure.guarded_pattern_projections()[1];
        let other_field = procedure
            .source_mapping(other.binder_source)
            .unwrap()
            .locator
            .anchor()
            .span();
        let other_observation = ValueAtPoint::new(
            root.value_handle(other.binder).unwrap(),
            root.point_handle(other.point).unwrap(),
            ObservationPhase::AfterEffects,
            OracleCallContext::empty(),
        )
        .unwrap();
        let other_certificate = SelectedPatternEntry::validate(
            other_observation,
            other.ordinal,
            constructor,
            other_field,
            &[],
            &other.path,
        )
        .unwrap();
        let other_input = StableSelectedEntryInput {
            base,
            base_status: status,
            certificate: &other_certificate,
            admission_reads: reads,
            base_reads,
        };
        let mut other_encoded = CanonicalInput::default();
        other_input.write_stable_input(&mut other_encoded);
        assert_ne!(encoded, other_encoded.0);

        assert_eq!(base.selected_entry_gap(), None);
        assert_eq!(selected.selected_entry_gap(), Some(entry.gap()));
        let build = |snapshot| {
            ValueFlowPlan::try_new(
                root.clone(),
                vec![ValueFlowInput::new(snapshot, status)],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .unwrap()
        };
        let plain = build(base.clone());
        let mut selected = build(selected);
        // Other open gaps can mask this difference in aggregate quality. Make
        // even the classification equal to pin the independent actual marker.
        selected.discovery_status = plain.discovery_status;
        selected.discovery_complete = plain.discovery_complete;
        selected.structural_discovery_complete = plain.structural_discovery_complete;
        selected.snapshot_discoveries = plain.snapshot_discoveries.clone();
        selected.snapshot_completeness = SnapshotCompletenessIndex::new(
            &selected.snapshot_procedures,
            &selected.snapshot_discoveries,
        );
        assert!(!plain.has_same_propagation_semantics(&selected));
        assert_ne!(
            plain.propagation_semantics_digest(),
            selected.propagation_semantics_digest()
        );
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility(&[&plain, &selected, &selected]),
            vec![vec![0], vec![1, 2]]
        );
        assert!(matches!(
            ValueFlowPlan::union_observations(&[&plain, &selected]),
            Err(ValueFlowPlanError::IncompatibleObservationUnion)
        ));
        let union = ValueFlowPlan::union_observations(&[&selected, &selected]).unwrap();
        assert_eq!(
            union.snapshot_selection_domains,
            selected.snapshot_selection_domains
        );
        let rebuilt = selected
            .with_replaced_sources_and_edge_kills(
                Vec::new().into(),
                Vec::new(),
                &HashSet::default(),
                &HashSet::default(),
            )
            .unwrap();
        assert_eq!(
            rebuilt.snapshot_selection_domains,
            selected.snapshot_selection_domains
        );
        let mut quality = plain.clone();
        quality.snapshot_discoveries[0] = match &plain.snapshot_discoveries[0] {
            SnapshotDiscovery::Complete => SnapshotDiscovery::Incomplete { gap: None },
            _ => SnapshotDiscovery::Complete,
        };
        quality.snapshot_completeness = SnapshotCompletenessIndex::new(
            &quality.snapshot_procedures,
            &quality.snapshot_discoveries,
        );
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility(&[&plain, &quality]),
            vec![vec![0], vec![1]]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: stable snapshot identity must bind classification/context/gap to the actual procedure"
    )]
    fn stable_snapshot_records_preserve_associations_and_context_order() {
        let mut plan = value_flow_plan_from_source(
            "package fixture\nfunc first() {}\nfunc second() {}\nfunc run() { first(); second() }\n",
        );
        let calls = plan
            .root
            .semantics()
            .call_sites()
            .iter()
            .map(|call| plan.root.call_site_handle(call.id).unwrap())
            .collect::<Vec<_>>();
        let second = calls[0]
            .procedure()
            .artifact()
            .procedures()
            .iter()
            .find(|procedure| procedure.id() != plan.root.id())
            .unwrap()
            .id();
        let second = plan.root.artifact().procedure_handle(second).unwrap();
        plan.snapshot_procedures = vec![plan.root.clone(), second].into_boxed_slice();
        plan.snapshot_selection_domains =
            vec![(OracleCallContext::empty(), None); 2].into_boxed_slice();
        plan.snapshot_discoveries = vec![
            SnapshotDiscovery::Complete,
            SnapshotDiscovery::Incomplete { gap: None },
        ]
        .into_boxed_slice();
        plan.snapshot_completeness =
            SnapshotCompletenessIndex::new(&plan.snapshot_procedures, &plan.snapshot_discoveries);
        let digest = plan.propagation_semantics_digest();
        let mut reordered = plan.clone();
        reordered.snapshot_procedures.reverse();
        reordered.snapshot_selection_domains.reverse();
        reordered.snapshot_discoveries.reverse();
        reordered.snapshot_completeness = SnapshotCompletenessIndex::new(
            &reordered.snapshot_procedures,
            &reordered.snapshot_discoveries,
        );
        assert_eq!(digest, reordered.propagation_semantics_digest());
        assert!(plan.has_same_propagation_semantics(&reordered));
        assert!(!plan.has_same_executable_owners(&reordered));
        let mut swapped = plan.clone();
        swapped.snapshot_discoveries.reverse();
        swapped.snapshot_completeness = SnapshotCompletenessIndex::new(
            &swapped.snapshot_procedures,
            &swapped.snapshot_discoveries,
        );
        assert_ne!(digest, swapped.propagation_semantics_digest());
        let mut contextual = plan.clone();
        contextual.snapshot_selection_domains[0].0 =
            OracleCallContext::bounded(calls.clone(), OracleLimits::default());
        let contextual_digest = contextual.propagation_semantics_digest();
        assert_ne!(digest, contextual_digest);
        let mut truncated = contextual.clone();
        truncated.snapshot_selection_domains[0].0 = OracleCallContext::bounded(
            vec![calls[1].clone(), calls[0].clone(), calls[1].clone()],
            OracleLimits::default(),
        );
        assert_eq!(
            contextual.snapshot_selection_domains[0].0.calls(),
            truncated.snapshot_selection_domains[0].0.calls()
        );
        assert_ne!(contextual_digest, truncated.propagation_semantics_digest());

        contextual.snapshot_selection_domains[0].0 =
            OracleCallContext::bounded(calls.into_iter().rev().collect(), OracleLimits::default());
        assert_ne!(contextual_digest, contextual.propagation_semantics_digest());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9127: the public plan fingerprint hashed the workspace mount, so identical workspaces at different roots published different endpoint IDs"
    )]
    fn public_fingerprint_survives_separate_workspace_roots() {
        let source = "package fixture\nfunc run(input string) string { return input }\n";
        // Each plan materializes in its own temporary workspace root.
        let first = value_flow_plan_from_source(source);
        let second = value_flow_plan_from_source(source);
        assert_ne!(
            first.root().artifact().key().mount(),
            second.root().artifact().key().mount()
        );
        assert_eq!(first.public_fingerprint(), second.public_fingerprint());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9095: local relation input order changed the public plan fingerprint and endpoint IDs"
    )]
    fn public_fingerprint_ignores_equal_key_relation_input_order() {
        use crate::analyzer::semantic::{
            OracleRelationArena, OracleRelationId, OracleRelationKind, OracleRelationOwner,
            OracleRelationRecord, ValueFlowRelation, ValueFlowSnapshot,
        };

        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc run(input string) string { observed := input; return observed }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics")
            .available_value()
            .cloned()
            .expect("fixture artifact");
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
                    == Some("run")
            })
            .expect("fixture run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("run handle");
        let snapshot = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture relations")
            .available_value()
            .cloned()
            .expect("fixture snapshot");
        let relation = snapshot
            .relations()
            .iter()
            .find(|relation| {
                relation.kind == ValueFlowRelationKind::Assignment
                    && relation.proof == ProofStatus::Proven
                    && relation.completeness == EvidenceCompleteness::Complete
                    && !relation.id.record().evidence().is_empty()
            })
            .expect("fixture has a supported assignment");
        let build = |reverse: bool| {
            let limits = OracleLimits::default();
            let record = OracleRelationRecord::new(
                OracleRelationKind::ValueFlow,
                relation.id.record().evidence().to_vec(),
                limits,
            )
            .expect("supported relation evidence");
            let arena = OracleRelationArena::new(
                OracleRelationOwner::ProcedureValueFlow {
                    procedure: root.clone(),
                    context: OracleCallContext::empty(),
                },
                vec![record.clone(), record],
                limits,
            )
            .expect("two independent derivations");
            let mut exact: ValueFlowRelation = relation.clone();
            exact.id = arena
                .handle(OracleRelationId::new(0))
                .expect("first record");
            let mut partial = relation.clone();
            partial.id = arena
                .handle(OracleRelationId::new(1))
                .expect("second record");
            partial.proof = ProofStatus::Unproven("x".into());
            partial.completeness = EvidenceCompleteness::Partial("x".into());
            let relations = if reverse {
                vec![partial, exact]
            } else {
                vec![exact, partial]
            };
            let snapshot = ValueFlowSnapshot::new(
                root.clone(),
                OracleCallContext::empty(),
                relations,
                snapshot.coverage(),
                limits,
            )
            .expect("same-shape quality alternatives pass oracle validation");
            ValueFlowPlan::try_new(
                root.clone(),
                vec![ValueFlowInput::new(snapshot, SemanticInputStatus::Complete)],
                Vec::new(),
                Vec::new(),
                Vec::new(),
            )
            .expect("independently built plan")
        };
        let first = build(false);
        let second = build(true);
        assert_ne!(first.local_rules, second.local_rules);
        assert_eq!(first.public_fingerprint(), second.public_fingerprint());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3450: absent-member flow retained unrelated local transfers outside the sink slice"
    )]
    fn receiver_slice_drops_only_local_rules_that_cannot_reach_a_sink() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc run(input string, other string) string {\n    observed := input\n    dead := other\n    _ = dead\n    return observed\n}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
        let root = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture declares run");
        let mut budget = SemanticBudget::default();
        let snapshot_outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture value-flow snapshot materializes");
        let status = SemanticInputStatus::from_outcome(&snapshot_outcome);
        let snapshot = snapshot_outcome
            .available_value()
            .cloned()
            .expect("fixture value-flow snapshot remains available");
        let relations = snapshot.relations().to_vec();
        let observed = relations.last().expect("fixture retains a return relation");
        let sink_carrier = ValueFlowCarrier::from(&observed.target);
        let sink = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(observed.point(), 0, ValueFlowEventKind::Sink)
                .expect("fixture sink key is valid"),
            observed.point().clone(),
            ValueFlowObservationPhase::AfterEffects,
            sink_carrier,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let plan = ValueFlowPlan::try_new(
            root,
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            Vec::new(),
            vec![sink],
        )
        .expect("fixture value-flow plan");
        let before = plan.local_rules.len();
        let sliced = plan.retain_flows_reaching(std::iter::empty());

        assert!(
            sliced.local_rules.len() < before,
            "the dead assignment is sliced"
        );
        assert!(
            sliced
                .local_rules
                .iter()
                .any(|rule| rule.target == sliced.sinks[0].carrier),
            "the observed receiver chain remains"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#3446: 9e032012f530: indexed forward and reverse rule views must match the filtered reference under root scoping"
    )]
    fn local_rule_point_index_matches_filtered_reference_and_preserves_order() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc run(input string) string {\n    output := input\n    return output\n}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
        let root = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("fixture declares run");
        let mut budget = SemanticBudget::default();
        let snapshot_outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture value-flow snapshot materializes");
        let status = SemanticInputStatus::from_outcome(&snapshot_outcome);
        let snapshot = snapshot_outcome
            .available_value()
            .cloned()
            .expect("fixture value-flow snapshot remains available");
        let mut plan = ValueFlowPlan::try_new(
            root.clone(),
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("fixture value-flow plan");

        let mut points = Vec::new();
        for rule in &plan.local_rules {
            if !points.contains(&rule.point) {
                points.push(rule.point.clone());
            }
        }
        assert!(points.len() >= 2, "fixture has rules at multiple points");

        let mut rules = plan.local_rules.to_vec();
        for (ordinal, rule) in rules.iter_mut().enumerate() {
            rule.point = points[ordinal % points.len()].clone();
            rule.event_index = u32::try_from(ordinal / points.len())
                .expect("fixture relation count fits an event index");
        }
        rules.sort_by(compare_local_rules);
        plan.local_rules = rules.into_boxed_slice();
        plan.local_rule_point_index = build_local_rule_point_index(&plan.local_rules);

        let expected_by_point = points
            .iter()
            .map(|point| {
                let expected_rules = plan
                    .local_rules
                    .iter()
                    .filter(|rule| &rule.point == point)
                    .cloned()
                    .collect::<Vec<_>>();
                let expected_views = expected_rules
                    .iter()
                    .map(|rule| LocalRuleView {
                        event_index: rule.event_index,
                        source: rule.source,
                        target: rule.target,
                        kind: rule.kind,
                        transfer: rule.transfer,
                        complete: matches!(rule.proof, ProofStatus::Proven)
                            && matches!(rule.completeness, EvidenceCompleteness::Complete),
                        policy_local: rule.policy_local,
                        strong_update: rule.strong_update,
                        direct_cell_overwrite: rule.direct_cell_overwrite,
                        joins_same_event_alternative: rule.joins_same_event_alternative,
                    })
                    .collect::<Vec<_>>();
                (point.clone(), expected_rules, expected_views)
            })
            .collect::<Vec<_>>();

        for (point, expected_rules, expected_views) in &expected_by_point {
            let expected = plan
                .local_rules
                .iter()
                .enumerate()
                .filter(|(_, rule)| &rule.point == point)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let indexed = plan
                .local_rule_point_index
                .by_point
                .get(point)
                .map(|positions| positions.as_ref())
                .unwrap_or_default();
            assert_eq!(indexed, expected.as_slice(), "index positions differ");

            let forward_rules = plan.local_rules_at(point).cloned().collect::<Vec<_>>();
            assert_eq!(forward_rules, *expected_rules, "forward rules differ");

            let mut reverse_views = expected_views.clone();
            reverse_views.reverse();
            assert_eq!(
                plan.local_rule_views(point).collect::<Vec<_>>(),
                *expected_views,
                "forward views differ"
            );
            assert_eq!(
                plan.local_rule_views_reverse_at(point).collect::<Vec<_>>(),
                reverse_views,
                "reverse views differ"
            );
        }

        plan.infeasible_points =
            Box::new([(root.clone(), vec![points[1].id()].into_boxed_slice())]);
        assert_eq!(
            plan.local_rule_views(&points[0]).collect::<Vec<_>>(),
            expected_by_point[0].2
        );
        assert!(
            plan.local_rule_views(&points[1]).next().is_none(),
            "infeasible point suppresses forward rules"
        );
        assert_eq!(
            plan.local_rule_views_reverse_at(&points[0])
                .collect::<Vec<_>>(),
            expected_by_point[0]
                .2
                .iter()
                .copied()
                .rev()
                .collect::<Vec<_>>()
        );
        assert!(
            plan.local_rule_views_reverse_at(&points[1])
                .next()
                .is_none(),
            "infeasible point suppresses reverse rules"
        );

        plan.local_rules = Box::default();
        plan.local_rule_point_index = build_local_rule_point_index(&plan.local_rules);
        assert!(
            plan.local_rule_views(&points[0]).next().is_none(),
            "empty local-rule array yields no forward rules"
        );
        assert!(
            plan.local_rule_views_reverse_at(&points[0])
                .next()
                .is_none(),
            "empty local-rule array yields no reverse rules"
        );
    }

    #[test]
    fn caller_origin_indexes_preserve_formal_identity_across_snapshots() {
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc first(input []string) []string { alias := input; return alias }\nfunc second(input []string) []string { alias := input; return alias }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture artifact");
        let snapshots = ["first", "second"].map(|name| {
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
                .expect("fixture procedure");
            let mut budget = SemanticBudget::default();
            workspace
                .semantic_oracle_provider()
                .procedure_relations(
                    &procedure,
                    &OracleCallContext::empty(),
                    &mut SemanticRequest::new(&mut budget, &cancellation),
                )
                .expect("fixture relations")
                .available_value()
                .cloned()
                .expect("snapshot")
        });
        let actuals = snapshots.each_ref().map(|snapshot| {
            snapshot
                .relations()
                .iter()
                .find_map(|relation| {
                    if relation.kind == ValueFlowRelationKind::NormalReturn
                        && let ValueFlowEndpoint::Value(value) = &relation.source
                    {
                        Some(value.clone())
                    } else {
                        None
                    }
                })
                .expect("returned alias")
        });
        assert_eq!(actuals[0].id(), actuals[1].id(), "same local numbering");
        let limits = call_location_oracle_limits(8);
        let mut indexes = CallerOriginIndexes::default();
        let limited = caller_storage_origins(
            &CallArgumentEndpoint::Value(actuals[0].clone()),
            Some(&snapshots[0]),
            0,
            limits,
            &mut indexes,
        );
        assert!(limited.incomplete);
        assert!(limited.origins.is_empty());
        for ordinal in [0, 1, 0, 1] {
            let snapshot = &snapshots[ordinal];
            let search = caller_storage_origins(
                &CallArgumentEndpoint::Value(actuals[ordinal].clone()),
                Some(snapshot),
                8,
                limits,
                &mut indexes,
            );
            assert!(!search.incomplete);
            assert_eq!(search.origins.len(), 1);
            let expected = crate::analyzer::semantic::ProcedurePortHandle::parameter(
                snapshot.procedure().clone(),
                0,
            )
            .expect("input formal");
            assert_eq!(
                search.origins[0].location.path().root(),
                &AccessPathRoot::ProcedurePort(expected)
            );
            assert_eq!(search.origins[0].proof, ProofStatus::Proven);
            assert_eq!(
                search.origins[0].completeness,
                EvidenceCompleteness::Complete
            );
        }
        let foreign = caller_storage_origins(
            &CallArgumentEndpoint::Value(actuals[1].clone()),
            Some(&snapshots[0]),
            8,
            limits,
            &mut indexes,
        );
        assert!(foreign.incomplete);
        assert!(foreign.origins.is_empty());
        assert_eq!(indexes.entries.len(), 2, "one index per exact snapshot");
    }

    struct CallLocationFixture {
        _project: crate::inline_project::BuiltInlineTestProject,
        workspace: crate::analyzer::WorkspaceAnalyzer,
        procedures: Vec<ProcedureHandle>,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<CallBindings>,
    }

    fn call_location_fixture(
        source: &str,
        names: &[&str],
        edges: &[(usize, usize, usize)],
    ) -> CallLocationFixture {
        use crate::analyzer::semantic::{DispatchCandidate, DispatchResult};
        use crate::value_flow::{ValueFlowCache, ValueFlowProvider, WorkspaceValueFlowProvider};

        let project = InlineTestProject::with_language(Language::Java)
            .file("Holder.java", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("Holder.java"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics")
            .available_value()
            .cloned()
            .expect("fixture artifact");
        let procedures = names
            .iter()
            .map(|name| {
                artifact
                    .procedures()
                    .iter()
                    .find(|procedure| {
                        procedure.locator().declaration().last_segment_name() == Some(*name)
                    })
                    .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                    .expect("fixture procedure")
            })
            .collect::<Vec<_>>();
        let context = OracleCallContext::empty();
        let limits = OracleLimits::default();
        let provider = WorkspaceValueFlowProvider::new(&workspace, ValueFlowCache::default());
        let snapshots = procedures
            .iter()
            .map(|procedure| {
                let outcome = provider
                    .procedure_snapshot(
                        procedure,
                        &context,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .expect("structured snapshot");
                ValueFlowInput::new(
                    outcome
                        .available_value()
                        .cloned()
                        .expect("snapshot payload"),
                    SemanticInputStatus::from_outcome(&outcome),
                )
            })
            .collect();
        let bindings = edges
            .iter()
            .map(|&(caller, ordinal, callee)| {
                let caller = &procedures[caller];
                let call = caller
                    .call_site_handle(caller.semantics().call_sites()[ordinal].id)
                    .expect("fixture call");
                // Control dispatch enumeration while retaining real handles,
                // call-scoped provenance and structured binding construction.
                let mut candidates = [DispatchCandidate::new(
                    procedures[callee].clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                    [],
                    limits,
                )
                .expect("controlled dispatch candidate")];
                crate::analyzer::semantic::workspace_oracle::dispatch::attach_dispatch_provenance(
                    &call,
                    &mut candidates,
                    &mut [],
                    None,
                    None,
                    limits,
                )
                .expect("call-scoped candidate evidence");
                let dispatch = DispatchResult::new(
                    &call,
                    candidates.to_vec(),
                    Vec::new(),
                    CandidateCoverage::Exhaustive,
                    limits,
                )
                .expect("validated and sealed dispatch candidates");
                let outcome = provider
                    .call_bindings(
                        &call,
                        &dispatch.candidates()[0],
                        &context,
                        &mut SemanticRequest::new(&mut budget, &cancellation),
                    )
                    .expect("structured bindings");
                let binding = outcome.available_value().cloned().expect("binding payload");
                assert_eq!(binding.coverage(), CandidateCoverage::Exhaustive);
                assert!(!binding.context().was_truncated());
                binding
            })
            .collect();
        drop(provider);
        CallLocationFixture {
            _project: project,
            workspace,
            procedures,
            snapshots,
            bindings,
        }
    }

    #[test]
    #[hardwon("#11031: incomplete call binding or callee snapshot suppressed a global passthrough")]
    fn incomplete_call_binding_input_preserves_global_passthrough() {
        use crate::dataflow::SemanticInputStatus::{Complete, Unknown};
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        let fixture = call_location_fixture(
            r#"class Holder {
    static String q;
    static void first() { q = "first"; }
    static void second() { q = "second"; }
    static void driver() { first(); }
}
"#,
            &["driver", "first", "second"],
            &[(0, 0, 1), (0, 0, 2)],
        );
        let root = &fixture.procedures[0];
        let snapshots = &fixture.snapshots;
        let bindings = &fixture.bindings;
        let call = bindings[0].call().clone();
        let global = snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) if is_global_root(location.path().root()) => {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee touches global");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let call_point = root
            .point_handle(
                root.semantics()
                    .call_site(call.id())
                    .expect("call row")
                    .point,
            )
            .expect("call point");
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source).expect("source key"),
            entry.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        for (statuses, callee_statuses, extra_snapshot_statuses) in [
            (vec![Complete], vec![Complete], vec![]),
            (vec![Unknown], vec![Complete], vec![]),
            (vec![Complete, Complete], vec![Complete, Complete], vec![]),
            (vec![Complete, Unknown], vec![Complete, Complete], vec![]),
            (vec![Unknown, Complete], vec![Complete, Complete], vec![]),
            (vec![Complete], vec![Unknown], vec![]),
            (vec![Complete, Complete], vec![Complete, Unknown], vec![]),
            (vec![Complete, Complete], vec![Unknown, Complete], vec![]),
            (vec![Complete], vec![Complete], vec![(1, Complete)]),
            (vec![Complete], vec![Complete], vec![(1, Unknown)]),
            (vec![Complete], vec![Unknown], vec![(1, Complete)]),
        ] {
            for reverse in [false, true] {
                let complete = statuses
                    .iter()
                    .chain(&callee_statuses)
                    .all(|status| status.is_complete())
                    && extra_snapshot_statuses
                        .iter()
                        .all(|(_, status)| status.is_complete());
                let mut inputs = bindings
                    .iter()
                    .zip(&statuses)
                    .map(|(binding, status)| ValueFlowInput::new(binding.clone(), *status))
                    .collect::<Vec<_>>();
                let mut mounted_snapshots = vec![snapshots[0].clone()];
                for (input, status) in snapshots[1..=statuses.len()].iter().zip(&callee_statuses) {
                    assert!(
                        input.status().is_complete(),
                        "fixture callee input starts complete"
                    );
                    assert_eq!(input.value().coverage(), CandidateCoverage::Exhaustive);
                    // Unknown with exhaustive retained payload must remain
                    // Incomplete, rather than Open/no-gap becoming refined Complete.
                    mounted_snapshots.push(ValueFlowInput::new(input.value().clone(), *status));
                }
                for (index, status) in &extra_snapshot_statuses {
                    mounted_snapshots.push(ValueFlowInput::new(
                        snapshots[*index].value().clone(),
                        *status,
                    ));
                }
                if reverse {
                    inputs.reverse();
                    mounted_snapshots.reverse();
                }
                let plan = ValueFlowPlan::try_new(
                    root.clone(),
                    mounted_snapshots,
                    inputs,
                    vec![source.clone()],
                    Vec::new(),
                )
                .expect("global call plan");
                if !complete {
                    assert!(!plan.discovery_complete());
                    assert_eq!(plan.discovery_status(), SemanticInputStatus::Unknown);
                }
                let carrier = plan.carrier_id(&global).expect("global carrier");
                for binding in bindings.iter().take(statuses.len()) {
                    for kind in [
                        CallFlowRuleKind::Call,
                        CallFlowRuleKind::NormalReturn,
                        CallFlowRuleKind::ExceptionalReturn,
                    ] {
                        assert!(
                            plan.call_rules_in_context(&call, binding.callee(), kind, None)
                                .any(|rule| rule.source == carrier
                                    && rule.target == carrier
                                    && rule.proof == ProofStatus::Proven
                                    && rule.completeness == EvidenceCompleteness::Complete)
                        );
                    }
                }
                let fact = ValueFlowFact::carrier_fact(
                    plan.sources().next().expect("seed source").0,
                    carrier,
                    ValueFlowUncertainty::empty(),
                );
                for kind in [
                    IcfgEdgeKind::CallToNormalContinuation,
                    IcfgEdgeKind::CallToExceptionalContinuation,
                ] {
                    let continuation = root
                        .point_handle(match kind {
                            IcfgEdgeKind::CallToNormalContinuation => {
                                root.semantics().normal_exit_point()
                            }
                            IcfgEdgeKind::CallToExceptionalContinuation => {
                                root.semantics().exceptional_exit_point()
                            }
                            _ => unreachable!("only call continuations are tested"),
                        })
                        .expect("continuation");
                    let edge = DataflowEdge::new(
                        kind,
                        Some(&call),
                        &call_point,
                        &continuation,
                        &ProofStatus::Proven,
                        &EvidenceCompleteness::Complete,
                    );
                    let mut output = Facts(Vec::new());
                    ValueFlowProblem::new(&plan).call_to_return_flow(edge, fact, &mut output);
                    assert_eq!(
                        output.0.iter().any(|emitted| {
                            emitted.source() == fact.source() && emitted.carrier() == Some(carrier)
                        }),
                        !complete,
                        "bindings={statuses:?}, callees={callee_statuses:?}, extra_snapshots={extra_snapshot_statuses:?}, reverse={reverse}, kind={kind:?}, facts={:?}",
                        output.0
                    );
                    if complete {
                        assert!(output.0.is_empty(), "complete call replaces passthrough");
                    }
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#11031: curated replacement lost globals by trusting unexecuted native return rules"
    )]
    fn curated_replacement_preserves_globals_in_summary_execution() {
        use crate::dataflow::{
            DataflowRequest, ExternalSummaryContentHash, ExternalSummaryModelId, SolverBudget,
            SummaryExit,
        };
        use crate::value_flow::solve_value_flow_with_summaries;

        let fixture = call_location_fixture(
            "class Holder { static int q;\n\
             static int first(int x) { int read = q; return 0; }\n\
             static void driver(int x) { int result = first(x); } }\n",
            &["driver", "first"],
            &[(0, 0, 1)],
        );
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let call = fixture.bindings[0].call();
        let row = root.semantics().call_site(call.id()).expect("call row");
        let point = root.point_handle(row.point).expect("call point");
        let continuations = [
            root.point_handle(
                row.normal_continuation
                    .target()
                    .expect("normal continuation"),
            )
            .expect("normal point"),
            root.point_handle(
                row.exceptional_continuation
                    .target()
                    .expect("exceptional continuation"),
            )
            .expect("exceptional point"),
        ];
        assert!(continuations.iter().all(|next| next != &point));
        let global = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) if is_global_root(location.path().root()) => {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("native callee reads the global");
        let argument = ValueFlowCarrier::for_value(
            root.value_handle(row.arguments[0].value)
                .expect("argument value"),
        );
        let returned = ValueFlowCarrier::for_value(
            root.value_handle(row.result.expect("call result"))
                .expect("result value"),
        );
        let sources: Vec<_> = [global.clone(), argument.clone()]
            .into_iter()
            .enumerate()
            .map(|(ordinal, carrier)| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(
                        &point,
                        u32::try_from(ordinal).unwrap(),
                        ValueFlowEventKind::Source,
                    )
                    .expect("source key"),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier,
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect();
        let mut sinks = continuations
            .iter()
            .map(|next| {
                ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(next, 0, ValueFlowEventKind::Sink)
                        .expect("global sink key"),
                    next.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    global.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect::<Vec<_>>();
        sinks.push(ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(&continuations[0], 1, ValueFlowEventKind::Sink)
                .expect("scalar sink key"),
            continuations[0].clone(),
            ValueFlowObservationPhase::BeforeEffects,
            returned.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        ));
        let base = ValueFlowPlan::try_new(
            root.clone(),
            fixture.snapshots.clone(),
            vec![ValueFlowInput::new(
                fixture.bindings[0].clone(),
                SemanticInputStatus::Complete,
            )],
            sources,
            sinks,
        )
        .expect("native complete plan");
        assert!(
            base.discovery_complete(),
            "retain real complete caller/callee inputs"
        );
        let model = CuratedCallModel::try_new(
            ExternalSummaryModelId::new("test.scalar-replacement").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"scalar-replacement"),
            vec![
                SummaryTransfer::try_new(
                    SummaryPort::Parameter(0),
                    SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::NormalReturn)
                        .unwrap(),
                    SummaryEvidence::proven_complete(),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        for curated in [false, true] {
            let plan = if curated {
                base.clone()
                    .with_curated_call_models(vec![ValueFlowCuratedCallModel::new(
                        call.clone(),
                        model.clone(),
                    )])
                    .expect("test-only scalar replacement")
            } else {
                base.clone()
            };
            assert_eq!(plan.has_curated_call_model(call), curated);
            let global_id = plan.carrier_id(&global).expect("global carrier");
            // These native positives remain independently valid plan rows even
            // when the model prevents the engine from executing them.
            for kind in [
                CallFlowRuleKind::Call,
                CallFlowRuleKind::NormalReturn,
                CallFlowRuleKind::ExceptionalReturn,
            ] {
                assert!(
                    plan.call_rules_in_context(call, callee, kind, None)
                        .any(|rule| {
                            rule.source == global_id
                                && rule.target == global_id
                                && rule.proof == ProofStatus::Proven
                                && rule.completeness == EvidenceCompleteness::Complete
                        }),
                    "retained native positive {kind:?}, curated={curated}"
                );
            }
            let cancellation = CancellationToken::default();
            let result = solve_value_flow_with_summaries(
                root,
                &fixture.workspace.icfg_provider(),
                &plan,
                &mut SemanticBudget::default(),
                &mut DataflowRequest::new(&mut SolverBudget::default(), &cancellation),
            )
            .expect("actual summary execution");
            let meets = |source_carrier: &ValueFlowCarrier,
                         sink_carrier: &ValueFlowCarrier,
                         sink_point: &ProgramPointHandle| {
                result.meetings().iter().any(|meeting| {
                    plan.source(meeting.source()).expect("source").carrier() == source_carrier
                        && plan.sink(meeting.sink()).expect("sink").carrier() == sink_carrier
                        && plan.sink(meeting.sink()).expect("sink").point() == sink_point
                })
            };
            // The native body returns a constant. Only the curated scalar row
            // can make the argument reach its result, proving replacement ran.
            assert_eq!(
                meets(&argument, &returned, &continuations[0]),
                curated,
                "scalar model positive, curated={curated}, result={result:?}"
            );
            assert!(
                meets(&global, &global, &continuations[0]),
                "unchanged global across actual normal continuation, curated={curated}, result={result:?}"
            );
            if curated {
                assert!(
                    meets(&global, &global, &continuations[1]),
                    "replacement scaffolding preserves global at exceptional continuation, result={result:?}"
                );
            }
        }
    }

    #[test]
    #[hardwon("#11031: backward global bypass preserved identity suppressed by forward transport")]
    fn global_call_identity_agrees_in_forward_and_inverse_callbacks() {
        use crate::dataflow::{
            BackwardDistributiveDataflowProblem, DataflowEdge, DataflowOutput,
            DistributiveDataflowProblem, SemanticInputStatus,
        };
        use crate::value_flow::{
            BackwardValueFlowFact, BackwardValueFlowPhase, ValueFlowFact, ValueFlowProblem,
            ValueFlowUncertainty,
        };

        let fixture = call_location_fixture(
            "class Holder { static int q; static int untouched;\n\
             static void first() { q = 1; }\n\
             static void driver(int ordinary) { untouched = 0; first(); } }\n",
            &["driver", "first"],
            &[(0, 0, 1)],
        );
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let call = fixture.bindings[0].call();
        let call_row = root.semantics().call_site(call.id()).expect("call row");
        let call_point = root.point_handle(call_row.point).expect("call point");
        let normal = root
            .point_handle(
                call_row
                    .normal_continuation
                    .target()
                    .expect("normal continuation"),
            )
            .expect("normal point");
        let exceptional = root
            .point_handle(
                call_row
                    .exceptional_continuation
                    .target()
                    .expect("exceptional continuation"),
            )
            .expect("exceptional point");
        assert_ne!(
            normal, call_point,
            "sink and source must be distinct points"
        );
        assert_ne!(
            exceptional, call_point,
            "sink and source must be distinct points"
        );
        let touched = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) if is_global_root(location.path().root()) => {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee global");
        let untouched = fixture.snapshots[0]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) if is_global_root(location.path().root()) => {
                    let carrier = ValueFlowCarrier::Location(location.clone());
                    (carrier != touched).then_some(carrier)
                }
                _ => None,
            })
            .expect("caller global untouched by the callee");
        let ordinary = ValueFlowCarrier::Port(
            ProcedurePortHandle::parameter(root.clone(), 0).expect("ordinary parameter"),
        );
        let carriers = [touched.clone(), untouched, ordinary];
        let sources = carriers
            .iter()
            .enumerate()
            .map(|(ordinal, carrier)| {
                ValueFlowSourceSpec::new(
                    ValueFlowEventKey::at_point(
                        &call_point,
                        u32::try_from(ordinal).unwrap(),
                        ValueFlowEventKind::Source,
                    )
                    .expect("source key"),
                    call_point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                )
            })
            .collect::<Vec<_>>();
        let mut sinks = Vec::new();
        for point in [&normal, &exceptional] {
            for (ordinal, carrier) in carriers.iter().enumerate() {
                sinks.push(ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(
                        point,
                        u32::try_from(ordinal).unwrap(),
                        ValueFlowEventKind::Sink,
                    )
                    .expect("sink key"),
                    point.clone(),
                    ValueFlowObservationPhase::BeforeEffects,
                    carrier.clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                ));
            }
        }
        struct Facts<T>(Vec<T>);
        impl<T> DataflowOutput<T> for Facts<T> {
            fn emit(&mut self, fact: T) -> bool {
                self.0.push(fact);
                true
            }
        }
        let explicit_boundary = DispatchBoundaryKind::Unresolved;
        for (binding_status, callee_status, curated) in [
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Complete,
                false,
            ),
            (
                SemanticInputStatus::Unknown,
                SemanticInputStatus::Complete,
                false,
            ),
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Unknown,
                false,
            ),
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Complete,
                true,
            ),
            (
                SemanticInputStatus::Unknown,
                SemanticInputStatus::Complete,
                true,
            ),
            (
                SemanticInputStatus::Complete,
                SemanticInputStatus::Unknown,
                true,
            ),
        ] {
            assert!(fixture.snapshots[1].status().is_complete());
            assert_eq!(
                fixture.snapshots[1].value().coverage(),
                CandidateCoverage::Exhaustive
            );
            let plan = ValueFlowPlan::try_new(
                root.clone(),
                vec![
                    fixture.snapshots[0].clone(),
                    ValueFlowInput::new(fixture.snapshots[1].value().clone(), callee_status),
                ],
                vec![ValueFlowInput::new(
                    fixture.bindings[0].clone(),
                    binding_status,
                )],
                sources.clone(),
                sinks.clone(),
            )
            .expect("structured forward/backward plan");
            let plan = if curated {
                // This void, no-argument replacement states no transfers. Its
                // unrelated globals still use the implicit caller identity.
                plan.with_curated_call_models(vec![ValueFlowCuratedCallModel::new(
                    call.clone(),
                    CuratedCallModel::try_new(
                        crate::dataflow::ExternalSummaryModelId::new("test.void-replacement")
                            .unwrap(),
                        crate::dataflow::ExternalSummaryContentHash::hash_bytes(
                            b"void-replacement",
                        ),
                        Vec::new(),
                    )
                    .unwrap(),
                )])
                .expect("test-only replacement model")
            } else {
                plan
            };
            let complete = binding_status.is_complete() && callee_status.is_complete();
            assert_eq!(
                plan.discovery_complete(),
                complete,
                "complete twin must actually qualify for complete reverse semantics"
            );
            assert!(!plan.has_contextual_bindings());
            assert!(!plan.has_edge_kills());
            // This invokes the real reverse validator. Incomplete discovery
            // remains a result/planner constraint, not a fabricated rejection.
            let inverse =
                crate::value_flow::backward_client::backward_problem_without_captures_for_test(
                    &plan,
                )
                .expect("actual reverse-plan admission");
            let forward = ValueFlowProblem::new(&plan);
            for (kind, continuation) in [
                (IcfgEdgeKind::CallToNormalContinuation, &normal),
                (IcfgEdgeKind::CallToExceptionalContinuation, &exceptional),
            ] {
                for carrier_model in &carriers {
                    let carrier = plan.carrier_id(carrier_model).expect("carrier id");
                    let source = plan
                        .sources()
                        .find(|(_, source)| source.carrier() == carrier_model)
                        .expect("bound source")
                        .0;
                    let sink = plan
                        .sinks()
                        .find(|(_, sink)| {
                            sink.point() == continuation && sink.carrier() == carrier_model
                        })
                        .expect("bound sink")
                        .0;
                    for boundary in [None, Some(&explicit_boundary)] {
                        let mut forward_edge = DataflowEdge::new(
                            kind,
                            Some(call),
                            &call_point,
                            continuation,
                            &ProofStatus::Proven,
                            &EvidenceCompleteness::Complete,
                        );
                        let mut inverse_edge = DataflowEdge::new(
                            kind,
                            Some(call),
                            &call_point,
                            continuation,
                            &ProofStatus::Proven,
                            &EvidenceCompleteness::Complete,
                        );
                        if let Some(boundary) = boundary {
                            forward_edge = forward_edge.with_boundary(boundary);
                            inverse_edge = inverse_edge.with_boundary(boundary);
                        }
                        let mut forward_out = Facts(Vec::new());
                        forward.call_to_return_flow(
                            forward_edge,
                            ValueFlowFact::carrier_fact(
                                source,
                                carrier,
                                ValueFlowUncertainty::empty(),
                            ),
                            &mut forward_out,
                        );
                        let mut inverse_out = Facts(Vec::new());
                        inverse.call_to_return_predecessor_flow(
                            inverse_edge,
                            BackwardValueFlowFact::Demand {
                                sink,
                                carrier,
                                phase: BackwardValueFlowPhase::BeforeEffects,
                                uncertainty: ValueFlowUncertainty::empty(),
                            },
                            &mut inverse_out,
                        );
                        let preserved =
                            curated || !complete || carrier_model != &touched || boundary.is_some();
                        let forward_identity = forward_out.0.iter().find(|row| {
                            row.source() == Some(source) && row.carrier() == Some(carrier)
                        });
                        let inverse_identity = inverse_out.0.iter().find(|row| matches!(row,
                            BackwardValueFlowFact::Demand { carrier: candidate, .. } if *candidate == carrier));
                        assert_eq!(
                            forward_identity.is_some(),
                            preserved,
                            "forward curated={curated},binding={binding_status:?},callee={callee_status:?},kind={kind:?},boundary={boundary:?},carrier={carrier_model:?}"
                        );
                        assert_eq!(
                            inverse_identity.is_some(),
                            preserved,
                            "inverse curated={curated},binding={binding_status:?},callee={callee_status:?},kind={kind:?},boundary={boundary:?},carrier={carrier_model:?}"
                        );
                        assert_eq!(inverse_out.0.iter().any(|row| row.source() == Some(source)
                            && row.sink() == Some(sink)), preserved,
                            "a removed bypass must not meet its caller source");
                        if let (Some(forward), Some(inverse)) = (forward_identity, inverse_identity)
                        {
                            assert_eq!(forward.uncertainty(), inverse.uncertainty());
                        }
                    }
                }
            }
            // Implicit caller identity is distinct from independently proven
            // global Call/Return transport, which must stay usable both ways.
            let global = plan.carrier_id(&touched).expect("global id");
            let source = plan
                .sources()
                .find(|(_, source)| source.carrier() == &touched)
                .expect("global source")
                .0;
            let entry = callee
                .point_handle(callee.semantics().entry_point())
                .expect("callee entry");
            let normal_exit = callee
                .point_handle(callee.semantics().normal_exit_point())
                .expect("normal exit");
            let exceptional_exit = callee
                .point_handle(callee.semantics().exceptional_exit_point())
                .expect("exceptional exit");
            for (kind, rule_kind, from, to) in [
                (
                    IcfgEdgeKind::Call,
                    CallFlowRuleKind::Call,
                    &call_point,
                    &entry,
                ),
                (
                    IcfgEdgeKind::NormalReturn,
                    CallFlowRuleKind::NormalReturn,
                    &normal_exit,
                    &normal,
                ),
                (
                    IcfgEdgeKind::ExceptionalReturn,
                    CallFlowRuleKind::ExceptionalReturn,
                    &exceptional_exit,
                    &exceptional,
                ),
            ] {
                let sink_point = if kind == IcfgEdgeKind::Call {
                    &normal
                } else {
                    to
                };
                let sink = plan
                    .sinks()
                    .find(|(_, sink)| sink.point() == sink_point && sink.carrier() == &touched)
                    .expect("global sink")
                    .0;
                assert!(
                    plan.call_rules_in_context(call, callee, rule_kind, None)
                        .any(|rule| {
                            rule.source == global
                                && rule.target == global
                                && rule.proof == ProofStatus::Proven
                                && rule.completeness == EvidenceCompleteness::Complete
                        })
                );
                let forward_edge = DataflowEdge::new(
                    kind,
                    Some(call),
                    from,
                    to,
                    &ProofStatus::Proven,
                    &EvidenceCompleteness::Complete,
                );
                let inverse_edge = DataflowEdge::new(
                    kind,
                    Some(call),
                    from,
                    to,
                    &ProofStatus::Proven,
                    &EvidenceCompleteness::Complete,
                );
                let mut forward_out = Facts(Vec::new());
                let fact =
                    ValueFlowFact::carrier_fact(source, global, ValueFlowUncertainty::empty());
                let mut inverse_out = Facts(Vec::new());
                let demand = BackwardValueFlowFact::Demand {
                    sink,
                    carrier: global,
                    phase: BackwardValueFlowPhase::BeforeEffects,
                    uncertainty: ValueFlowUncertainty::empty(),
                };
                match kind {
                    IcfgEdgeKind::Call => {
                        forward.call_flow(forward_edge, fact, &mut forward_out);
                        inverse.call_predecessor_flow(inverse_edge, demand, &mut inverse_out);
                    }
                    IcfgEdgeKind::NormalReturn | IcfgEdgeKind::ExceptionalReturn => {
                        forward.return_flow(forward_edge, fact, &mut forward_out);
                        inverse.return_predecessor_flow(inverse_edge, demand, &mut inverse_out);
                    }
                    _ => unreachable!("known call/return transports only"),
                }
                assert!(forward_out.0.iter().any(|row| row.source() == Some(source)
                    && row.carrier() == Some(global)
                    && row.uncertainty().is_empty()));
                assert!(inverse_out.0.iter().any(|row| matches!(row,
                    BackwardValueFlowFact::Demand { carrier, uncertainty, .. }
                        if *carrier == global && uncertainty.is_empty())));
                if kind == IcfgEdgeKind::Call {
                    assert!(
                        inverse_out.0.iter().any(|row| row.source() == Some(source)
                            && row.sink() == Some(sink)
                            && row.uncertainty().is_empty()),
                        "known positive source still meets through the callee-entry path"
                    );
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#11031: global call callbacks rescanned snapshots, bindings and incomplete calls per fact"
    )]
    fn global_snapshot_completeness_is_folded_once_for_repeated_callbacks() {
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        let mut source = String::from(
            "class Holder { static int q; static void first() { q = 1; } static void second() { q = 2; } static void driver() { first(); first(); first(); }\n",
        );
        let mut names = vec![
            String::from("driver"),
            String::from("first"),
            String::from("second"),
        ];
        // The first call has two targets and a repeated first target. The
        // second is incomplete; the third deliberately has no binding.
        let mut edges = vec![(0, 0, 1), (0, 0, 2), (0, 0, 1), (0, 1, 1)];
        for index in 0..64 {
            let name = format!("spare{index:03}");
            source.push_str(&format!("static void {name}() {{ first(); }}\n"));
            names.push(name);
            edges.push((index + 3, 0, 1));
        }
        source.push_str("static void missing() {} }\n");
        names.push(String::from("missing"));
        let names = names.iter().map(String::as_str).collect::<Vec<_>>();
        let fixture = call_location_fixture(&source, &names, &edges);
        let root = &fixture.procedures[0];
        let callee = &fixture.procedures[1];
        let missing = fixture
            .procedures
            .last()
            .expect("unmounted fixture procedure");
        let call = fixture.bindings[0].call();
        let incomplete_call = root
            .call_site_handle(root.semantics().call_sites()[1].id)
            .expect("incomplete fixture call");
        let unbound_call = root
            .call_site_handle(root.semantics().call_sites()[2].id)
            .expect("unbound fixture call");
        let global = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) if is_global_root(location.path().root()) => {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee global");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source).expect("source key"),
            entry,
            ValueFlowObservationPhase::BeforeEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        for (partial, reverse) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut snapshots = fixture.snapshots[..fixture.snapshots.len() - 1].to_vec();
            if partial {
                assert_eq!(
                    snapshots[1].value().coverage(),
                    CandidateCoverage::Exhaustive
                );
                snapshots.push(ValueFlowInput::new(
                    snapshots[1].value().clone(),
                    SemanticInputStatus::Unknown,
                ));
            }
            let rows = snapshots.len();
            let mut bindings = fixture
                .bindings
                .iter()
                .map(|binding| {
                    ValueFlowInput::new(
                        binding.clone(),
                        if binding.call() == call {
                            SemanticInputStatus::Complete
                        } else {
                            SemanticInputStatus::Unknown
                        },
                    )
                })
                .collect::<Vec<_>>();
            if reverse {
                bindings.reverse();
            }
            let plan = ValueFlowPlan::try_new(
                root.clone(),
                snapshots,
                bindings,
                vec![source.clone()],
                Vec::new(),
            )
            .expect("many-snapshot plan");
            assert_eq!(plan.snapshot_completeness.construction_visits, rows);
            assert_eq!(
                plan.call_binding_index.construction_pair_visits,
                plan.binding_pairs.len()
            );
            assert_eq!(
                plan.call_binding_index.construction_ledger_visits,
                plan.incomplete_binding_calls.len()
            );
            assert!(plan.binding_pairs.len() > 64);
            assert!(plan.incomplete_binding_calls.len() >= 65);
            for (bound_call, targets) in &plan.call_binding_index.by_call {
                let positions = plan
                    .binding_pairs
                    .iter()
                    .enumerate()
                    .filter(|(_, (candidate, _))| candidate == bound_call)
                    .map(|(position, _)| position)
                    .collect::<Vec<_>>();
                assert_eq!(
                    targets.positions.as_ref(),
                    positions.as_slice(),
                    "preserve authoritative order and duplicate positions"
                );
                assert_eq!(
                    targets.complete,
                    !plan.incomplete_binding_calls.contains(bound_call)
                );
            }
            assert_eq!(
                plan.call_binding_index
                    .by_call
                    .get(call)
                    .expect("target call")
                    .positions
                    .len(),
                3
            );
            assert!(
                plan.call_binding_index
                    .by_call
                    .get(call)
                    .expect("target call")
                    .complete
            );
            assert!(
                !plan
                    .call_binding_index
                    .by_call
                    .get(&incomplete_call)
                    .expect("incomplete call")
                    .complete
            );
            assert!(plan.has_binding_for_call(call));
            assert!(plan.has_binding_for_call(&incomplete_call));
            assert!(!plan.has_binding_for_call(&unbound_call));

            assert_eq!(
                plan.snapshot_completeness
                    .by_artifact
                    .values()
                    .map(HashMap::len)
                    .sum::<usize>(),
                fixture.snapshots.len() - 1
            );
            assert!(!plan.snapshot_completeness.is_complete(missing));
            assert_eq!(plan.snapshot_completeness.is_complete(callee), !partial);
            assert_eq!(plan.snapshot_completeness.owned_artifact_keys, 1);
            let key = callee.artifact().key();
            let rematerialized_key = key.clone();
            assert_ne!(
                key.path().as_str().as_ptr(),
                rematerialized_key.path().as_str().as_ptr()
            );
            assert_eq!(
                plan.snapshot_completeness.is_complete_key(
                    &rematerialized_key,
                    callee.id(),
                    callee.interpretation(),
                ),
                !partial
            );
            assert!(!plan.snapshot_completeness.is_complete_key(
                &rematerialized_key,
                missing.id(),
                missing.interpretation(),
            ));
            let unknown_artifact = SemanticArtifactKey::new(
                key.mount(),
                crate::analyzer::semantic::WorkspaceRelativePath::new("unmounted.java")
                    .expect("relative path"),
                key.language(),
                key.revision(),
                key.adapter().clone(),
                key.ir_version(),
                key.configuration(),
                key.dependencies(),
            );
            assert!(!plan.snapshot_completeness.is_complete_key(
                &unknown_artifact,
                callee.id(),
                callee.interpretation(),
            ));
            let before = plan.snapshot_completeness.lookup_count();
            let owned_keys_before = plan.snapshot_completeness.owned_artifact_keys;
            let carrier = plan.carrier_id(&global).expect("global carrier");
            let fact = ValueFlowFact::carrier_fact(
                plan.sources().next().expect("source").0,
                carrier,
                ValueFlowUncertainty::empty(),
            );
            // Reference the authoritative arrays directly. This deliberately
            // uses full linear scans, not either derived lookup under test.
            let linear_replacement = |probe: &CallSiteHandle, kind: IcfgEdgeKind| {
                let rule_kind = match kind {
                    IcfgEdgeKind::CallToNormalContinuation => CallFlowRuleKind::NormalReturn,
                    IcfgEdgeKind::CallToExceptionalContinuation => {
                        CallFlowRuleKind::ExceptionalReturn
                    }
                    _ => unreachable!("continuations only"),
                };
                if plan.has_contextual_bindings() || plan.incomplete_binding_calls.contains(probe) {
                    return (false, 0);
                }
                let mut examined = 0usize;
                for (_, target) in plan
                    .binding_pairs
                    .iter()
                    .filter(|(candidate, _)| candidate == probe)
                {
                    examined += 1;
                    let mut found = false;
                    for (procedure, discovery) in plan
                        .snapshot_procedures
                        .iter()
                        .zip(plan.snapshot_discoveries.iter())
                    {
                        if procedure.durable_key() == target.durable_key() {
                            found = true;
                            if !matches!(discovery, SnapshotDiscovery::Complete) {
                                return (false, examined);
                            }
                        }
                    }
                    if !found
                        || !plan.call_rules.iter().any(|rule| {
                            rule.call == *probe
                                && rule.callee == *target
                                && rule.kind == rule_kind
                                && rule.source == carrier
                                && rule.target == carrier
                                && matches!(rule.proof, ProofStatus::Proven)
                                && matches!(rule.completeness, EvidenceCompleteness::Complete)
                        })
                    {
                        return (false, examined);
                    }
                }
                (examined != 0, examined)
            };
            let mut total_examined = 0usize;
            for _ in 0..128 {
                for probe in [call, &incomplete_call, &unbound_call] {
                    for kind in [
                        IcfgEdgeKind::CallToNormalContinuation,
                        IcfgEdgeKind::CallToExceptionalContinuation,
                    ] {
                        let (replaces, examined) = linear_replacement(probe, kind);
                        assert_eq!(replaces, probe == call && !partial);
                        let call_row = root.semantics().call_site(probe.id()).expect("call row");
                        let point = root.point_handle(call_row.point).expect("call point");
                        let continuation = match kind {
                            IcfgEdgeKind::CallToNormalContinuation => call_row.normal_continuation,
                            IcfgEdgeKind::CallToExceptionalContinuation => {
                                call_row.exceptional_continuation
                            }
                            _ => unreachable!("call continuations only"),
                        }
                        .target()
                        .expect("real continuation target");
                        let target = root.point_handle(continuation).expect("continuation");
                        let before_examined = plan.call_binding_index.target_examination_count();
                        let mut output = Facts(Vec::new());
                        ValueFlowProblem::new(&plan).call_to_return_flow(
                            DataflowEdge::new(
                                kind,
                                Some(probe),
                                &point,
                                &target,
                                &ProofStatus::Proven,
                                &EvidenceCompleteness::Complete,
                            ),
                            fact,
                            &mut output,
                        );
                        assert_eq!(
                            output.0.iter().any(|row| row.source() == fact.source()
                                && row.carrier() == Some(carrier)),
                            !replaces,
                            "linear specification: partial={partial}, reverse={reverse}, call={probe:?}, kind={kind:?}"
                        );
                        assert_eq!(
                            plan.call_binding_index.target_examination_count() - before_examined,
                            examined,
                            "counts every indexed position dereferenced, not matches of a hidden full filter"
                        );
                        total_examined += examined;
                    }
                }
            }
            assert!(total_examined > 0 && total_examined <= 256 * 3);
            assert_eq!(
                plan.snapshot_completeness.lookup_count() - before,
                total_examined
            );
            assert_eq!(
                plan.call_binding_index.target_examination_count(),
                total_examined
            );
            assert_eq!(
                plan.call_binding_index.construction_pair_visits,
                plan.binding_pairs.len()
            );
            assert_eq!(
                plan.call_binding_index.construction_ledger_visits,
                plan.incomplete_binding_calls.len()
            );
            let pins = Arc::strong_count(root.artifact());
            let cloned_index = plan.call_binding_index.clone();
            assert_eq!(
                Arc::strong_count(root.artifact()),
                pins + plan.call_binding_index.by_call.len()
            );
            assert_eq!(cloned_index.by_call, plan.call_binding_index.by_call);
            assert_eq!(cloned_index.target_examination_count(), 0);
            drop(cloned_index);
            assert_eq!(Arc::strong_count(root.artifact()), pins);
            assert_eq!(
                plan.snapshot_completeness.owned_artifact_keys, owned_keys_before,
                "borrowed callback lookups materialize no owned artifact keys"
            );
            assert_eq!(
                plan.snapshot_completeness.construction_visits, rows,
                "callbacks never fold the snapshot domain again"
            );
            let rebuilt = plan
                .with_replaced_sources_and_edge_kills(
                    vec![source.clone()].into(),
                    Vec::new(),
                    &HashSet::default(),
                    &HashSet::default(),
                )
                .expect("source reconstruction");
            assert_eq!(rebuilt.snapshot_completeness.construction_visits, rows);
            assert_eq!(rebuilt.snapshot_completeness.lookup_count(), 0);
            assert_eq!(
                rebuilt.call_binding_index.by_call,
                plan.call_binding_index.by_call
            );
            assert_eq!(rebuilt.call_binding_index.target_examination_count(), 0);
            assert_eq!(
                rebuilt.call_binding_index.construction_pair_visits,
                plan.binding_pairs.len()
            );
            assert_eq!(
                rebuilt.call_binding_index.construction_ledger_visits,
                plan.incomplete_binding_calls.len()
            );
            assert_eq!(
                plan.snapshot_completeness.by_artifact,
                rebuilt.snapshot_completeness.by_artifact
            );
            assert!(
                plan == rebuilt,
                "derived lookup counters do not affect input equality"
            );
            assert_eq!(
                plan.propagation_semantics_digest(),
                rebuilt.propagation_semantics_digest()
            );
            let union = ValueFlowPlan::union_observations(&[&plan, &rebuilt])
                .expect("matching snapshot domain");
            assert_eq!(union.snapshot_completeness.construction_visits, rows);
            assert_eq!(union.snapshot_completeness.lookup_count(), 0);
            assert_eq!(
                union.call_binding_index.by_call,
                plan.call_binding_index.by_call
            );
            assert_eq!(union.call_binding_index.target_examination_count(), 0);
            assert_eq!(
                union.call_binding_index.construction_pair_visits,
                plan.binding_pairs.len()
            );
            assert_eq!(
                union.call_binding_index.construction_ledger_visits,
                plan.incomplete_binding_calls.len()
            );
            assert!(!union.snapshot_completeness.is_complete(missing));
            assert_eq!(union.snapshot_completeness.is_complete(callee), !partial);
            let mut call_heap = crate::analyzer::store::cache_budget::RetainedHeap::default();
            plan.call_binding_index.retained_heap(&mut call_heap);
            let call_heap_bytes = call_heap.total();
            assert_eq!(
                call_heap_bytes,
                plan.call_binding_index.retained_heap_bytes()
            );
            let call_table = crate::analyzer::semantic::service::retained_hash_table_bytes::<(
                CallSiteHandle,
                CallBindingTargets,
            )>(plan.call_binding_index.by_call.capacity());
            assert_eq!(
                call_heap_bytes - call_table,
                plan.binding_pairs.len() * std::mem::size_of::<usize>(),
                "one charged boxed position for every binding, including duplicates"
            );
            let mut heap = crate::analyzer::store::cache_budget::RetainedHeap::default();
            plan.snapshot_completeness.retained_heap(&mut heap);
            let heap_bytes = heap.total();
            assert_eq!(heap_bytes, plan.snapshot_completeness.retained_heap_bytes());
            let table = crate::analyzer::semantic::service::retained_hash_table_bytes::<(
                SemanticArtifactKey,
                SnapshotProcedureCompleteness,
            )>(plan.snapshot_completeness.by_artifact.capacity())
            .saturating_add(
                plan.snapshot_completeness
                    .by_artifact
                    .values()
                    .map(|procedures| {
                        crate::analyzer::semantic::service::retained_hash_table_bytes::<(
                            (
                                crate::analyzer::semantic::ProcedureId,
                                crate::analyzer::semantic::ProcedureInterpretation,
                            ),
                            bool,
                        )>(procedures.capacity())
                    })
                    .sum::<usize>(),
            );
            assert!(
                heap_bytes > table,
                "owned key paths and adapter names are charged too"
            );
        }
    }

    #[test]
    #[hardwon(
        "#11031: different global bypass ledgers shared propagation identity and observation union"
    )]
    fn incomplete_global_call_ledgers_separate_propagation_and_union() {
        use crate::dataflow::SemanticInputStatus::{Complete, Unknown};
        use crate::dataflow::{DataflowEdge, DataflowOutput, DistributiveDataflowProblem};
        use crate::value_flow::{ValueFlowFact, ValueFlowProblem, ValueFlowUncertainty};

        let fixture = call_location_fixture(
            "class Holder { static int q;\n\
             static void first() { q = 1; }\n\
             static void driver() { first(); first(); } }\n",
            &["driver", "first"],
            &[(0, 0, 1), (0, 1, 1)],
        );
        let root = &fixture.procedures[0];
        let mut bindings = fixture.bindings.clone();
        bindings.sort_by(compare_bindings);
        let c0 = bindings[0].call();
        let c1 = bindings[1].call();
        assert_eq!(compare_calls(c0, c1), Ordering::Less);
        let global = fixture.snapshots[1]
            .value()
            .relations()
            .iter()
            .flat_map(|relation| [&relation.source, &relation.target])
            .find_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) if is_global_root(location.path().root()) => {
                    Some(ValueFlowCarrier::Location(location.clone()))
                }
                _ => None,
            })
            .expect("callee global");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 0, ValueFlowEventKind::Source).expect("source key"),
            entry.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let build = |statuses: [SemanticInputStatus; 2], reverse| {
            let mut inputs = bindings
                .iter()
                .zip(statuses)
                .map(|(binding, status)| ValueFlowInput::new(binding.clone(), status))
                .collect::<Vec<_>>();
            if reverse {
                inputs.reverse();
            }
            ValueFlowPlan::try_new(
                root.clone(),
                // The caller's native call residuals legitimately follow binding
                // quality. Omit that snapshot so this boundary isolates plans
                // with identical snapshot evidence and different call ledgers.
                vec![fixture.snapshots[1].clone()],
                inputs,
                vec![source.clone()],
                Vec::new(),
            )
            .expect("global call plan")
        };
        let a = build([Unknown, Unknown], false);
        let b = build([Unknown, Complete], false);
        assert_eq!(a.discovery_status, b.discovery_status);
        assert_eq!(a.first_incomplete_cause, b.first_incomplete_cause);
        assert!(matches!(a.first_incomplete_cause.as_ref(),
            Some(ValueFlowIncompleteCause::CallBinding { call, .. }
                | ValueFlowIncompleteCause::CallBindingCoverage { call, .. }
                | ValueFlowIncompleteCause::CallResolution { call, .. }) if call == c0));
        assert_eq!(a.discovery_complete, b.discovery_complete);
        assert_eq!(
            a.structural_discovery_complete,
            b.structural_discovery_complete
        );
        assert_eq!(
            a.non_snapshot_discovery_complete,
            b.non_snapshot_discovery_complete
        );
        assert_eq!(a.snapshot_discoveries, b.snapshot_discoveries);
        assert_eq!(a.local_rules, b.local_rules);
        assert_eq!(a.call_rules, b.call_rules);
        assert_eq!(a.carriers, b.carriers);
        assert_eq!(a.binding_pairs, b.binding_pairs);
        assert_eq!(a.fallback_profiles, b.fallback_profiles);
        assert_eq!(a.payload_calls, b.payload_calls);
        assert_eq!(a.payload_projections, b.payload_projections);
        assert_eq!(a.snapshot_selection_domains, b.snapshot_selection_domains);
        assert_eq!(a.endpoint_discovery_complete, b.endpoint_discovery_complete);
        assert_eq!(a.ambiguous_dispatch, b.ambiguous_dispatch);
        assert_eq!(
            a.incomplete_binding_calls.as_ref(),
            &[c0.clone(), c1.clone()]
        );
        assert_eq!(
            b.incomplete_binding_calls.as_ref(),
            std::slice::from_ref(c0)
        );

        struct Facts(Vec<ValueFlowFact>);
        impl DataflowOutput<ValueFlowFact> for Facts {
            fn emit(&mut self, fact: ValueFlowFact) -> bool {
                self.0.push(fact);
                true
            }
        }
        let callback = |plan: &ValueFlowPlan, kind| {
            let carrier = plan.carrier_id(&global).expect("global carrier");
            let fact = ValueFlowFact::carrier_fact(
                plan.sources().next().expect("source").0,
                carrier,
                ValueFlowUncertainty::empty(),
            );
            let point = root
                .point_handle(root.semantics().call_site(c1.id()).expect("call row").point)
                .expect("call point");
            let target = root
                .point_handle(match kind {
                    IcfgEdgeKind::CallToNormalContinuation => root.semantics().normal_exit_point(),
                    IcfgEdgeKind::CallToExceptionalContinuation => {
                        root.semantics().exceptional_exit_point()
                    }
                    _ => unreachable!("call continuations only"),
                })
                .expect("continuation");
            let mut output = Facts(Vec::new());
            ValueFlowProblem::new(plan).call_to_return_flow(
                DataflowEdge::new(
                    kind,
                    Some(c1),
                    &point,
                    &target,
                    &ProofStatus::Proven,
                    &EvidenceCompleteness::Complete,
                ),
                fact,
                &mut output,
            );
            output
                .0
                .iter()
                .any(|row| row.source() == fact.source() && row.carrier() == Some(carrier))
        };
        for kind in [
            IcfgEdgeKind::CallToNormalContinuation,
            IcfgEdgeKind::CallToExceptionalContinuation,
        ] {
            assert!(callback(&a, kind));
            assert!(!callback(&b, kind));
        }
        assert_ne!(
            a.propagation_semantics_digest(),
            b.propagation_semantics_digest()
        );
        assert!(!a.has_same_propagation_semantics(&b));
        assert!(!a.has_same_executable_owners(&b));
        assert!(!a.has_same_inputs(&b));
        assert!(!a.has_same_non_source_inputs(&b));
        assert!(a != b);
        let hash_trace = |plan: &ValueFlowPlan| {
            let mut trace = HashTrace::default();
            plan.hash(&mut trace);
            trace.0
        };
        assert_ne!(hash_trace(&a), hash_trace(&b));
        for plans in [[&a, &b], [&b, &a]] {
            assert!(matches!(
                ValueFlowPlan::union_observations(&plans),
                Err(ValueFlowPlanError::IncompatibleObservationUnion)
            ));
        }
        let reversed = build([Unknown, Unknown], true);
        assert_eq!(
            a.incomplete_binding_calls,
            reversed.incomplete_binding_calls
        );
        assert_eq!(
            a.propagation_semantics_digest(),
            reversed.propagation_semantics_digest()
        );
        assert!(a == reversed);
        let rebuild = |sources| {
            a.with_replaced_sources_and_edge_kills(
                sources,
                Vec::new(),
                &HashSet::default(),
                &HashSet::default(),
            )
            .expect("same-ledger reconstruction")
        };
        let reconstructed = rebuild(vec![source.clone()].into());
        assert!(a.has_same_inputs(&reconstructed));
        assert!(a.has_same_executable_owners(&reconstructed));
        assert_eq!(
            a.propagation_semantics_digest(),
            reconstructed.propagation_semantics_digest()
        );
        let extra = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&entry, 1, ValueFlowEventKind::Source)
                .expect("extra source key"),
            entry.clone(),
            ValueFlowObservationPhase::AfterEffects,
            global.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let observed = rebuild(vec![source.clone(), extra].into());
        assert!(a.has_same_propagation_semantics(&observed));
        let union = ValueFlowPlan::union_observations(&[&a, &observed])
            .expect("equal-ledger observations share");
        assert_eq!(a.incomplete_binding_calls, union.incomplete_binding_calls);
        for kind in [
            IcfgEdgeKind::CallToNormalContinuation,
            IcfgEdgeKind::CallToExceptionalContinuation,
        ] {
            assert!(callback(&union, kind));
        }
        let empty = build([Complete, Complete], false);
        assert!(empty.incomplete_binding_calls.is_empty());
        let tag = b"incomplete_binding_calls";
        assert!(
            !empty
                .canonical_propagation_input()
                .0
                .windows(tag.len())
                .any(|bytes| bytes == tag)
        );
        assert!(
            !hash_trace(&empty)
                .windows(tag.len())
                .any(|bytes| bytes == tag)
        );
        assert!(
            a.canonical_propagation_input()
                .0
                .windows(tag.len())
                .any(|bytes| bytes == tag)
        );
        assert!(hash_trace(&a).windows(tag.len()).any(|bytes| bytes == tag));
    }

    #[test]
    #[hardwon("#11031: recursive global closure retained unbounded owned location memberships")]
    fn global_closure_membership_cap_preserves_recursion_and_missing_snapshots() {
        let fixture = call_location_fixture(
            "class Holder { static int q, r;\n\
             static void driver() { middle(); }\n\
             static void middle() { q = 1; leaf(); }\n\
             static void leaf() { r = 2; middle(); } }\n",
            &["driver", "middle", "leaf"],
            &[(0, 0, 1), (1, 0, 2), (2, 0, 1)],
        );
        let mut bindings = fixture
            .bindings
            .iter()
            .cloned()
            .map(|binding| ValueFlowInput::new(binding, SemanticInputStatus::Complete))
            .collect::<Vec<_>>();
        bindings.push(bindings[0].clone());
        let mut admission = PlanRelationAdmission::new(6);
        let reach = global_location_reach(
            &fixture.snapshots,
            &bindings,
            &mut admission,
            &mut GlobalLocationConstruction::new(1000),
        )
        .expect("three procedures each reach two globals");
        assert_eq!(
            admission.count, 6,
            "recursive and duplicate visits are free"
        );
        assert_eq!(admission.materialized_memberships, 6);
        assert!(reach.values().all(|locations| locations.len() == 2));
        let originals = fixture
            .snapshots
            .iter()
            .flat_map(|input| input.value().relations())
            .flat_map(|relation| [&relation.source, &relation.target])
            .filter_map(|endpoint| match endpoint {
                ValueFlowEndpoint::Location(location) => Some(location.as_ref()),
                _ => None,
            })
            .collect::<Vec<_>>();
        for location in reach.values().flat_map(|locations| locations.iter()) {
            assert!(
                originals
                    .iter()
                    .any(|original| std::ptr::eq(*location, *original))
            );
        }
        let mut limited = PlanRelationAdmission::new(5);
        assert!(matches!(
            global_location_reach(
                &fixture.snapshots,
                &bindings,
                &mut limited,
                &mut GlobalLocationConstruction::new(1000)
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert_eq!(limited.count, 5, "reject before inserting the sixth cell");
        assert_eq!(limited.materialized_memberships, 5);
        assert_eq!(limited.materialized_call_rules, 0);
        assert_eq!(limited.relation_carrier_candidates, 0);

        // The intermediate has no snapshot, but still carries leaf's global
        // to its callers. Emission itself retains the old callee-snapshot gate.
        let snapshots = vec![fixture.snapshots[0].clone(), fixture.snapshots[2].clone()];
        let mut admission = PlanRelationAdmission::new(3);
        let reach = global_location_reach(
            &snapshots,
            &bindings,
            &mut admission,
            &mut GlobalLocationConstruction::new(1000),
        )
        .expect("one global through three procedures, including missing middle");
        assert_eq!(admission.count, 3);
        assert_eq!(reach[&fixture.procedures[0].durable_key()].len(), 1);
        assert_eq!(reach[&fixture.procedures[1].durable_key()].len(), 1);
        let mut rules = Vec::new();
        let mut rows = PlanRelationAdmission::new(3);
        append_global_call_location_rules(
            &fixture.bindings[0],
            &snapshots,
            &reach,
            &mut InitialCallLocationRules {
                rules: &mut rules,
                admission: &mut rows,
            },
        )
        .expect("missing callee snapshot emits nothing");
        assert!(rules.is_empty());
        assert_eq!(rows.count, 0);
        append_global_call_location_rules(
            &fixture.bindings[1],
            &snapshots,
            &reach,
            &mut InitialCallLocationRules {
                rules: &mut rules,
                admission: &mut rows,
            },
        )
        .expect("present leaf emits its triplet even with missing caller snapshot");
        assert_eq!(rules.len(), 3);
    }

    #[test]
    #[hardwon(
        "#11031: repeated call/global expansion cloned rules before checking the combined relation limit"
    )]
    fn global_call_batches_reserve_the_combined_relation_allowance_before_cloning() {
        let fixture = call_location_fixture(
            "class Holder { static int q, r;\n\
             static void first() { q = 1; r = 2; }\n\
             static void driver() { first(); first(); } }\n",
            &["driver", "first"],
            &[(0, 0, 1), (0, 1, 1)],
        );
        let bindings = fixture
            .bindings
            .iter()
            .cloned()
            .map(|binding| ValueFlowInput::new(binding, SemanticInputStatus::Complete))
            .collect::<Vec<_>>();
        let base = fixture
            .snapshots
            .iter()
            .map(|input| input.value().relations().len())
            .sum::<usize>()
            + fixture
                .bindings
                .iter()
                .flat_map(CallBindings::bindings)
                .map(call_binding_rule_count)
                .sum::<usize>();
        let exact = base + 2 * 2 * 3;
        let build = |limit| {
            ValueFlowPlan::with_limits_and_call_behavior(
                fixture.procedures[0].clone(),
                fixture.snapshots.clone(),
                bindings.clone(),
                Vec::new(),
                Vec::new(),
                ValueFlowPlanLimits {
                    max_relations: limit,
                    ..ValueFlowPlanLimits::default()
                },
                UnmodeledCallBehavior::default(),
            )
        };
        assert!(build(exact).is_ok(), "exact combined boundary");
        assert!(matches!(
            build(exact - 1),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        let mut memberships = PlanRelationAdmission::new(exact);
        let reach = global_location_reach(
            &fixture.snapshots,
            &bindings,
            &mut memberships,
            &mut GlobalLocationConstruction::new(1000),
        )
        .expect("bounded global closure");
        let mut admission = PlanRelationAdmission::new(exact - 1);
        let mut candidates = Vec::new();
        for input in &fixture.snapshots {
            append_snapshot_relation_carriers(input.value(), &mut candidates, &mut admission)
                .expect("local rows fit");
        }
        for binding in fixture.bindings.iter().flat_map(CallBindings::bindings) {
            append_binding_carriers(binding, &mut candidates, &mut admission)
                .expect("ordinary binding rows fit");
        }
        assert_eq!(admission.count, base);
        assert_eq!(admission.relation_carrier_candidates, 2 * base);
        let mut rules = Vec::new();
        append_global_call_location_rules(
            &fixture.bindings[0],
            &fixture.snapshots,
            &reach,
            &mut InitialCallLocationRules {
                rules: &mut rules,
                admission: &mut admission,
            },
        )
        .expect("first six-rule batch fits");
        assert_eq!(admission.materialized_call_rules, 6);
        assert!(matches!(
            append_global_call_location_rules(
                &fixture.bindings[1],
                &fixture.snapshots,
                &reach,
                &mut InitialCallLocationRules {
                    rules: &mut rules,
                    admission: &mut admission
                },
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert_eq!(admission.count, base + 6);
        assert_eq!(rules.len(), 6);
        assert_eq!(
            admission.materialized_call_rules, 6,
            "failed batch cloned no rules"
        );
        assert_eq!(admission.relation_carrier_candidates, 2 * base);
        append_pending_call_carriers(&rules, &mut candidates, &mut admission);
        assert_eq!(admission.relation_carrier_candidates, 2 * (base + 6));
        assert_eq!(candidates.len(), 2 * admission.count);

        let mut rejected =
            PlanRelationAdmission::new(fixture.snapshots[1].value().relations().len() - 1);
        let mut candidates = Vec::new();
        assert!(matches!(
            append_snapshot_relation_carriers(
                fixture.snapshots[1].value(),
                &mut candidates,
                &mut rejected
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert!(candidates.is_empty());
        assert_eq!(rejected.relation_carrier_candidates, 0);
    }

    #[test]
    #[hardwon(
        "#11031: endpoint demand rounds regenerated global call rules before deduplication and admission"
    )]
    fn endpoint_call_rounds_deduplicate_projected_rules_without_recharging_globals() {
        let fixture = call_location_fixture(
            r#"class Holder {
    static String q;
    static int[] relay(int[] input) { q = "safe"; return input; }
    static void driver(int[] input) { relay(input); }
}
"#,
            &["driver", "relay"],
            &[(0, 0, 1)],
        );
        let binding = &fixture.bindings[0];
        let mapping = binding
            .bindings()
            .iter()
            .find_map(|binding| match binding {
                CallBinding::ArgumentGroup(group) => group.mappings().first(),
                _ => None,
            })
            .expect("relay argument mapping");
        assert!(
            matches!(mapping.value().conversion(), None | Some(Ok(_))),
            "fixture must preserve argument contents: {:?}",
            mapping.value().conversion()
        );
        let bindings = vec![ValueFlowInput::new(
            binding.clone(),
            SemanticInputStatus::Complete,
        )];
        let mut memberships = PlanRelationAdmission::new(100);
        let reach = global_location_reach(
            &fixture.snapshots,
            &bindings,
            &mut memberships,
            &mut GlobalLocationConstruction::new(1000),
        )
        .expect("bounded global closure");
        let mut admission = PlanRelationAdmission::new(100);
        let mut rules = Vec::new();
        append_global_call_location_rules(
            binding,
            &fixture.snapshots,
            &reach,
            &mut InitialCallLocationRules {
                rules: &mut rules,
                admission: &mut admission,
            },
        )
        .expect("one global batch");
        assert_eq!(rules.len(), 3);
        let mut seen = rules.iter().cloned().collect::<HashSet<_>>();
        let formal = ValueFlowCarrier::Port(
            ProcedurePortHandle::parameter(fixture.procedures[1].clone(), 0).expect("relay formal"),
        );
        let first = project_carrier(
            &formal,
            &[AccessSelector::Index(IndexSelector::Constant(0))],
            8,
        )
        .expect("first demanded element");
        let second = project_carrier(
            &formal,
            &[AccessSelector::Index(IndexSelector::Constant(1))],
            8,
        )
        .expect("second demanded element");
        let indexes = fixture
            .snapshots
            .iter()
            .map(|input| {
                (
                    input.value().procedure().clone(),
                    CallStorageRelationIndex::new(input.value()),
                )
            })
            .collect();
        let mut origins = CallerOriginIndexes::default();
        let mut first_round = None;
        let mut second_round = None;
        for demanded in [
            vec![first.clone()],
            vec![first.clone(), second.clone()],
            vec![first, second],
        ] {
            append_projected_call_location_rules(
                binding,
                &fixture.snapshots,
                &indexes,
                ValueFlowPlanLimits::default(),
                &mut origins,
                &mut EndpointCallLocationRules {
                    rules: &mut rules,
                    seen: &mut seen,
                    admission: &mut admission,
                },
                &demanded,
            )
            .expect("bounded endpoint round");
            assert_eq!(admission.count, rules.len());
            assert_eq!(
                rules
                    .iter()
                    .filter(|rule| matches!(&rule.source,
                ValueFlowCarrier::Location(location) if is_global_root(location.path().root())))
                    .count(),
                3
            );
            if let Some(previous) = second_round {
                assert_eq!(
                    admission.count, previous,
                    "revisited demand charges nothing"
                );
            } else if let Some(previous) = first_round {
                assert!(
                    admission.count > previous,
                    "second demand round adds another element"
                );
                second_round = Some(admission.count);
            } else {
                assert!(admission.count > 3, "formal demand emits projected rules");
                first_round = Some(admission.count);
            }
        }
        admission.limit = admission.count;
        let before = rules.len();
        let materialized_before = admission.materialized_call_rules;
        let extra = project_carrier(
            &formal,
            &[AccessSelector::Index(IndexSelector::Constant(2))],
            8,
        )
        .expect("new demanded element");
        assert!(matches!(
            append_projected_call_location_rules(
                binding,
                &fixture.snapshots,
                &indexes,
                ValueFlowPlanLimits::default(),
                &mut origins,
                &mut EndpointCallLocationRules {
                    rules: &mut rules,
                    seen: &mut seen,
                    admission: &mut admission
                },
                &[extra],
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert_eq!(
            rules.len(),
            before,
            "rejected projected rule was not retained"
        );
        assert_eq!(
            admission.materialized_call_rules,
            materialized_before + 1,
            "rejection materializes only one temporary for full rule equality"
        );
    }

    // Deliberately retain the old algorithm as a small, bounded order oracle.
    fn full_sweep_global_reference<'snapshot>(
        snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
        bindings: &[ValueFlowInput<CallBindings>],
    ) -> GlobalLocationReach<'snapshot> {
        assert!(snapshots.len() <= 8 && bindings.len() <= 16);
        let mut reach: HashMap<
            crate::analyzer::semantic::DurableProcedureKey,
            Vec<&AbstractLocation>,
        > = HashMap::default();
        for input in snapshots {
            let entry = reach
                .entry(input.value().procedure().durable_key())
                .or_default();
            for relation in input.value().relations() {
                for endpoint in [&relation.source, &relation.target] {
                    if let ValueFlowEndpoint::Location(location) = endpoint
                        && is_global_root(location.path().root())
                        && !is_procedure_scoped_static(
                            location.path().root(),
                            input
                                .value()
                                .procedure()
                                .semantics()
                                .locator()
                                .declaration(),
                        )
                        && !entry.contains(&location.as_ref())
                    {
                        entry.push(location);
                    }
                }
            }
        }
        loop {
            let mut changed = false;
            for input in bindings {
                let caller = input.value().call().procedure().durable_key();
                let callee = input.value().callee().durable_key();
                if caller == callee {
                    continue;
                }
                let mut entry = reach.remove(&caller).unwrap_or_default();
                if let Some(inherited) = reach.get(&callee) {
                    for &location in inherited {
                        if !entry.contains(&location) {
                            entry.push(location);
                            changed = true;
                        }
                    }
                }
                reach.insert(caller, entry);
            }
            if !changed {
                break;
            }
        }
        reach
            .into_iter()
            .map(|(key, locations)| (key, locations.into_boxed_slice()))
            .collect()
    }

    #[test]
    #[hardwon(
        "#11031: global closure optimization could reorder first-seen paths through cycles and missing snapshots"
    )]
    fn global_delta_preserves_full_sweep_order_for_cycles_and_missing_snapshots() {
        let fixture = call_location_fixture(
            "class Holder { static int q, r, s, t;\n\
             static void driver() { left(); right(); }\n\
             static void left() { q = 1; join(); }\n\
             static void right() { r = 2; join(); }\n\
             static void join() { s = 3; left(); middle(); }\n\
             static void middle() { leaf(); }\n\
             static void leaf() { t = 4; leaf(); } }\n",
            &["driver", "left", "right", "join", "middle", "leaf"],
            &[
                (0, 0, 1),
                (0, 1, 2),
                (1, 0, 3),
                (2, 0, 3),
                (3, 0, 1),
                (3, 1, 4),
                (4, 0, 5),
                (1, 0, 3),
                (5, 0, 5),
            ],
        );
        let snapshots = fixture
            .snapshots
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != 4)
            .map(|(_, input)| input.clone())
            .collect::<Vec<_>>();
        let bindings = fixture
            .bindings
            .iter()
            .cloned()
            .map(|binding| ValueFlowInput::new(binding, SemanticInputStatus::Complete))
            .collect::<Vec<_>>();
        for reverse in [false, true] {
            let mut inputs = bindings.clone();
            if reverse {
                inputs.reverse();
            }
            let expected = full_sweep_global_reference(&snapshots, &inputs);
            let mut memberships = PlanRelationAdmission::new(1000);
            let mut construction = GlobalLocationConstruction::new(1000);
            let actual =
                global_location_reach(&snapshots, &inputs, &mut memberships, &mut construction)
                    .expect("bounded ordered delta");
            assert_eq!(actual, expected, "reverse={reverse}");
            assert!(
                actual.contains_key(&fixture.procedures[4].durable_key()),
                "missing-snapshot intermediate retained"
            );
            assert_eq!(
                construction.retained_edges,
                bindings.len() - 1,
                "self edge excluded, duplicate retained"
            );
            assert_eq!(construction.setup_visits, bindings.len());
            assert!(construction.forward_schedules > 0);
            assert!(construction.backward_schedules > 0);
            assert_eq!(
                construction.work.count,
                construction.setup_visits
                    + construction.dirty_visits
                    + construction.scheduling_visits
                    + construction.delta_attempts
            );
        }
    }

    #[test]
    #[hardwon(
        "#11031: caller-before-callee global chains repeatedly scanned already-consumed closure prefixes"
    )]
    fn global_delta_chain_attempts_each_inherited_cell_once() {
        const N: usize = 64;
        const G: usize = 3;
        let names = (0..N)
            .map(|index| format!("f{index:03}"))
            .collect::<Vec<_>>();
        let mut source = String::from("class Holder { static int q, r, s;\n");
        for index in 0..N - 1 {
            source.push_str(&format!(
                "static void {}() {{ {}(); }}\n",
                names[index],
                names[index + 1]
            ));
        }
        source.push_str(&format!(
            "static void {}() {{ q = 1; r = 2; s = 3; }} }}\n",
            names[N - 1]
        ));
        let names = names.iter().map(String::as_str).collect::<Vec<_>>();
        let edges = (0..N - 1)
            .map(|index| (index, 0, index + 1))
            .collect::<Vec<_>>();
        let fixture = call_location_fixture(&source, &names, &edges);
        let bindings = fixture
            .bindings
            .iter()
            .cloned()
            .map(|binding| ValueFlowInput::new(binding, SemanticInputStatus::Complete))
            .collect::<Vec<_>>();
        let mut memberships = PlanRelationAdmission::new(N * G);
        let mut construction = GlobalLocationConstruction::new(10_000);
        let reach = global_location_reach(
            &fixture.snapshots,
            &bindings,
            &mut memberships,
            &mut construction,
        )
        .expect("linear delta chain");
        assert_eq!(reach.len(), N);
        assert!(reach.values().all(|locations| locations.len() == G));
        assert_eq!(memberships.materialized_memberships, N * G);
        assert_eq!(construction.retained_edges, N - 1);
        assert_eq!(construction.delta_attempts, G * (N - 1));
        assert_eq!(construction.setup_visits, N - 1);
        assert_eq!(construction.scheduling_visits, 2 * (N - 1) - 1);
        assert_eq!(construction.dirty_visits, 2 * (N - 1) - 1);
        assert_eq!(construction.work.count, (5 + G) * (N - 1) - 2);
    }

    #[test]
    #[hardwon(
        "#11031: global closure retained unbounded reverse edges and construction visits before refusing"
    )]
    fn global_delta_construction_limits_refuse_before_retaining_or_visiting() {
        let fixture = call_location_fixture(
            "class Holder { static int q; static void leaf() { q = 1; } static void driver() { leaf(); } }",
            &["driver", "leaf"],
            &[(0, 0, 1)],
        );
        let bindings = vec![ValueFlowInput::new(
            fixture.bindings[0].clone(),
            SemanticInputStatus::Complete,
        )];
        let mut memberships = PlanRelationAdmission::new(2);
        let mut exact = GlobalLocationConstruction::new(4);
        exact.edges = PlanRelationAdmission::new(1);
        let reach =
            global_location_reach(&fixture.snapshots, &bindings, &mut memberships, &mut exact)
                .expect("one edge, four work visits, two memberships fit exactly");
        assert_eq!(reach.len(), 2);
        assert_eq!(exact.edges.count, 1);
        assert_eq!(exact.retained_edges, 1);
        assert_eq!(exact.work.count, 4);
        assert_eq!(exact.delta_attempts, 1);
        assert_eq!(exact.edges.refused + exact.work.refused, 0);

        let mut memberships = PlanRelationAdmission::new(2);
        let mut edge_refused = GlobalLocationConstruction::new(4);
        edge_refused.edges = PlanRelationAdmission::new(0);
        assert!(matches!(
            global_location_reach(
                &fixture.snapshots,
                &bindings,
                &mut memberships,
                &mut edge_refused
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert_eq!(edge_refused.edges.refused, 1);
        assert_eq!(edge_refused.edges.count, 0);
        assert_eq!(
            edge_refused.retained_edges, 0,
            "no cursor/reverse edge allocated"
        );
        assert_eq!(edge_refused.setup_visits, 1);
        assert_eq!(edge_refused.scheduling_visits, 0);
        assert_eq!(edge_refused.delta_attempts, 0);

        let mut memberships = PlanRelationAdmission::new(2);
        let mut work_refused = GlobalLocationConstruction::new(3);
        assert!(matches!(
            global_location_reach(
                &fixture.snapshots,
                &bindings,
                &mut memberships,
                &mut work_refused
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert_eq!(work_refused.work.count, 3);
        assert_eq!(work_refused.work.refused, 1);
        assert_eq!(work_refused.retained_edges, 1);
        assert_eq!(
            work_refused.delta_attempts, 0,
            "reject before first inherited-cell attempt"
        );
        assert_eq!(
            memberships.materialized_memberships, 1,
            "no caller cell inserted"
        );

        let recursive = call_location_fixture(
            "class Holder { static int q; static void loop() { q = 1; loop(); } }",
            &["loop"],
            &[(0, 0, 0)],
        );
        let input =
            ValueFlowInput::new(recursive.bindings[0].clone(), SemanticInputStatus::Complete);
        let mut memberships = PlanRelationAdmission::new(1);
        let mut self_exact = GlobalLocationConstruction::new(1);
        global_location_reach(
            &recursive.snapshots,
            std::slice::from_ref(&input),
            &mut memberships,
            &mut self_exact,
        )
        .expect("self setup costs one visit without retaining an edge");
        assert_eq!(self_exact.setup_visits, 1);
        assert_eq!(self_exact.retained_edges, 0);
        let mut memberships = PlanRelationAdmission::new(1);
        let mut self_refused = GlobalLocationConstruction::new(1);
        assert!(matches!(
            global_location_reach(
                &recursive.snapshots,
                &[input.clone(), input],
                &mut memberships,
                &mut self_refused
            ),
            Err(ValueFlowPlanError::LimitExceeded)
        ));
        assert_eq!(self_refused.setup_visits, 1);
        assert_eq!(self_refused.work.count, 1);
        assert_eq!(self_refused.work.refused, 1);
        assert_eq!(self_refused.retained_edges, 0);
        let mut memberships = PlanRelationAdmission::new(1);
        let mut no_edges = GlobalLocationConstruction::new(0);
        global_location_reach(&recursive.snapshots, &[], &mut memberships, &mut no_edges)
            .expect("no binding visits require no work allowance");
        assert_eq!(no_edges.work.count, 0);
        assert_eq!(no_edges.retained_edges, 0);
    }

    #[test]
    fn call_rule_quality_includes_dispatch_candidate_quality() {
        let candidate_proof = ProofStatus::Unproven("multi-class dispatch".into());
        let candidate_completeness =
            EvidenceCompleteness::Partial("receiver set is incomplete".into());

        assert_eq!(
            merge_call_rule_proof(&candidate_proof, ProofStatus::Proven),
            candidate_proof
        );
        assert_eq!(
            merge_call_rule_completeness(&candidate_completeness, EvidenceCompleteness::Complete,),
            candidate_completeness
        );
    }

    #[test]
    fn summary_parameter_ports_invert_the_proven_actual_to_formal_mapping() {
        let reordered = [1, 0];
        let identity = [0, 1];
        assert_eq!(
            actual_argument_index_for_formal(0, Some(&reordered)),
            Some(1)
        );
        assert_eq!(
            actual_argument_index_for_formal(1, Some(&reordered)),
            Some(0)
        );
        let three_way = [2, 0, 1];
        assert_eq!(
            actual_argument_index_for_formal(0, Some(&three_way)),
            Some(1)
        );
        assert_eq!(
            actual_argument_index_for_formal(1, Some(&three_way)),
            Some(2)
        );
        assert_eq!(
            actual_argument_index_for_formal(2, Some(&three_way)),
            Some(0)
        );
        assert_eq!(
            actual_argument_index_for_formal(0, Some(&identity)),
            Some(0)
        );
        assert_eq!(
            actual_argument_index_for_formal(1, Some(&identity)),
            Some(1)
        );
        assert_eq!(actual_argument_index_for_formal(0, None), Some(0));
        assert_eq!(actual_argument_index_for_formal(2, Some(&reordered)), None);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2455: The issue #2455 relaxation applies only to a constant parameter; a local, receiver, or unknown value kind must remain non-vacuous."
    )]
    fn only_carrierless_constant_parameters_are_vacuous_summary_inputs() {
        assert!(carrierless_summary_input_is_vacuous(
            &SummaryPort::Parameter(0),
            Some(&SemanticValueKind::Constant),
        ));
        assert!(!carrierless_summary_input_is_vacuous(
            &SummaryPort::Parameter(0),
            Some(&SemanticValueKind::Local),
        ));
        assert!(!carrierless_summary_input_is_vacuous(
            &SummaryPort::Receiver,
            Some(&SemanticValueKind::Constant),
        ));
        assert!(!carrierless_summary_input_is_vacuous(
            &SummaryPort::Parameter(0),
            None,
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#4295: resolved external call coverage was omitted from propagation identity"
    )]
    fn resolved_external_call_set_has_order_independent_propagation_identity() {
        let plan = value_flow_plan_from_source(
            "package fixture\nfunc first() {}\nfunc second() {}\nfunc run() { first(); second() }\n",
        );
        let calls = plan
            .root()
            .semantics()
            .call_sites()
            .iter()
            .map(|call| plan.root().call_site_handle(call.id).expect("live call"))
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 2);
        let build = |resolved| {
            ValueFlowPlan::with_call_behavior_and_edge_kills_and_resolved_external_calls(
                plan.root().clone(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                UnmodeledCallBehavior::default(),
                resolved,
            )
            .expect("valid exact-call set")
        };
        let first = build(vec![calls[0].clone()]);
        let second = build(vec![calls[1].clone()]);
        let both = build(calls.clone());
        let reordered = build(vec![calls[1].clone(), calls[0].clone(), calls[1].clone()]);
        assert!(both.has_same_propagation_semantics(&reordered));
        assert_eq!(
            propagation_hash_trace(&both),
            propagation_hash_trace(&reordered)
        );
        assert!(!first.has_same_propagation_semantics(&second));
        assert!(matches!(
            ValueFlowPlan::union_observations(&[&first, &second]),
            Err(ValueFlowPlanError::IncompatibleObservationUnion)
        ));
        assert_ne!(
            propagation_hash_trace(&first),
            propagation_hash_trace(&second)
        );
        assert_ne!(
            propagation_hash_trace(&first),
            propagation_hash_trace(&both)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11634: conditional source dispatch obligations were omitted from propagation identity"
    )]
    fn conditional_source_dispatch_obligations_change_propagation_identity() {
        let base = value_flow_plan_from_source(
            "package fixture\nfunc first() {}\nfunc second() {}\nfunc run() { first(); second() }\n",
        );
        let calls = base
            .root()
            .semantics()
            .call_sites()
            .iter()
            .map(|call| base.root().call_site_handle(call.id).expect("live call"))
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 2);
        let point = base
            .root()
            .point_handle(base.root().semantics().entry_point())
            .expect("live entry point");
        let carrier = base
            .carriers
            .first()
            .expect("fixture has a carrier")
            .clone();
        let build = |required_call: &CallSiteHandle| {
            let trigger = ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source)
                    .expect("valid trigger event"),
                point.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                carrier.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            );
            let mut sources = ValueFlowSources::default();
            let trigger_id = sources.push(trigger);
            let trigger_list = sources.intern_list(vec![trigger_id]);
            let conditional = ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&point, 1, ValueFlowEventKind::Source)
                    .expect("valid conditional event"),
                point.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                carrier.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
            .when_sources_reach(trigger_list)
            .requiring_dispatches(vec![required_call.clone()].into_boxed_slice());
            sources.push(conditional);
            ValueFlowPlan::with_call_behavior_and_edge_kills_and_resolved_external_calls(
                base.root().clone(),
                Vec::new(),
                Vec::new(),
                sources,
                Vec::new(),
                Vec::new(),
                UnmodeledCallBehavior::default(),
                Vec::new(),
            )
            .expect("valid conditional-source plan")
        };

        let first = build(&calls[0]);
        let second = build(&calls[1]);
        assert!(!first.has_same_propagation_semantics(&second));
        assert_ne!(
            first.propagation_semantics_digest(),
            second.propagation_semantics_digest()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#11634: propagation identity omitted compared plan fields"
    )]
    fn every_written_propagation_input_changes_the_stable_digest() {
        use crate::analyzer::semantic::{
            SemanticBudgetDimension, SemanticBudgetExceeded, SemanticCapability,
        };
        let mut base = value_flow_plan_from_source(
            "package fixture\nfunc first() {}\nfunc second() {}\nfunc run(value string) string { copy := value; first(); second(); return copy }\n",
        );
        let calls = base
            .root()
            .semantics()
            .call_sites()
            .iter()
            .map(|call| base.root().call_site_handle(call.id).expect("live call"))
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 2);
        let second = base
            .root()
            .artifact()
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("second")
            })
            .and_then(|procedure| base.root().artifact().procedure_handle(procedure.id()))
            .expect("second procedure handle");
        let point = base
            .root()
            .point_handle(base.root().semantics().entry_point())
            .expect("live entry point");
        let source_carrier = base.carriers.first().expect("fixture carrier").clone();

        let mut sources = ValueFlowSources::default();
        let trigger = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source)
                .expect("valid trigger event"),
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            source_carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let trigger_id = sources.push(trigger);
        let trigger_list = sources.intern_list(vec![trigger_id]);
        let conditional = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 1, ValueFlowEventKind::Source)
                .expect("valid conditional event"),
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            source_carrier.clone(),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        )
        .when_sources_reach(trigger_list)
        .requiring_dispatches(vec![calls[0].clone()].into_boxed_slice());
        let conditional_id = sources.push(conditional);
        let alternate_trigger_list = sources.intern_list(vec![conditional_id]);
        let lists = sources.lists.into_lists();
        base.sources = sources
            .specs
            .into_iter()
            .enumerate()
            .map(|(index, spec)| BoundValueFlowSource {
                id: ValueFlowSourceId::try_from_index(index).expect("source ID fits"),
                carrier: base
                    .carrier_id(spec.carrier())
                    .expect("source carrier is in the plan"),
                activation_triggers: spec.activation_triggers(),
                spec,
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        base.source_key_order = source_key_order(&base.sources);
        base.source_lists = lists;
        let carrier_id = base.sources[0].carrier;
        let (edge_target, edge_kind) = point
            .procedure()
            .semantics()
            .successor_edges(point.id())
            .map(|(_, edge)| (edge.target_point, edge.kind))
            .next()
            .expect("entry point has a successor edge");
        let alternate_point = point
            .procedure()
            .point_handle(edge_target)
            .expect("successor point is live");
        base.edge_kills = vec![ValueFlowEdgeKillSpec {
            point: point.clone(),
            target: edge_target,
            kind: edge_kind,
            carrier: source_carrier.clone(),
            sources: trigger_list,
            labels: None,
        }]
        .into_boxed_slice();
        let local = base
            .local_rules
            .first()
            .expect("fixture local rule")
            .clone();
        let alternate_key_index = base
            .local_rules
            .first()
            .expect("fixture local rule")
            .target
            .index();
        assert_ne!(local.source.index(), alternate_key_index);
        let alternate_key = base.carrier_keys[alternate_key_index].clone();
        let local_source = local.source;
        let alternate_call = calls[1].clone();
        let call = calls[0].clone();
        base.call_rules = vec![CallFlowRule {
            context: OracleCallContext::empty(),
            call: call.clone(),
            callee: second.clone(),
            kind: CallFlowRuleKind::Call,
            transfer: None,
            source: local.source,
            target: local.target,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
        }]
        .into_boxed_slice();
        base.summary_location_bindings = vec![BoundSummaryLocationBinding {
            call: call.clone(),
            port: SummaryPort::Capture(crate::dataflow::SummaryLocationKey::from_digest(
                StableDigest::sha256(b"identity-capture"),
            )),
            carrier: Some(carrier_id),
        }]
        .into_boxed_slice();
        base.binding_pairs = vec![(call.clone(), second.clone())].into_boxed_slice();
        base.call_binding_index =
            CallBindingIndex::new(&base.binding_pairs, &base.incomplete_binding_calls);
        base.resolved_external_calls = vec![call.clone()].into_boxed_slice();
        base.collection_cell_calls = vec![call.clone()].into_boxed_slice();
        base.payload_calls = vec![(
            call.clone(),
            vec![crate::analyzer::semantic::PatternProjectionStep::Tuple(0)].into_boxed_slice(),
        )]
        .into_boxed_slice();
        base.payload_projections = vec![(
            base.root.clone(),
            StableDigest::sha256(b"payload-projection"),
        )]
        .into_boxed_slice();
        base.snapshot_procedures = vec![base.root.clone(), second.clone()].into_boxed_slice();
        base.snapshot_selection_domains =
            vec![(OracleCallContext::empty(), None); 2].into_boxed_slice();
        base.snapshot_discoveries = vec![SnapshotDiscovery::Complete; 2].into_boxed_slice();
        base.snapshot_completeness =
            SnapshotCompletenessIndex::new(&base.snapshot_procedures, &base.snapshot_discoveries);
        let model = CuratedCallModel::try_new(
            crate::dataflow::ExternalSummaryModelId::new("identity.guard").unwrap(),
            crate::dataflow::ExternalSummaryContentHash::hash_bytes(b"first content"),
            Vec::new(),
        )
        .unwrap();
        let alternate_model = CuratedCallModel::try_new(
            crate::dataflow::ExternalSummaryModelId::new("identity.guard").unwrap(),
            crate::dataflow::ExternalSummaryContentHash::hash_bytes(b"second content"),
            Vec::new(),
        )
        .unwrap();
        base.curated_call_models =
            vec![ValueFlowCuratedCallModel::new(call.clone(), model.clone())].into_boxed_slice();

        let schema = crate::dataflow::SummarySchemaVersion::CURRENT;
        let semantics = crate::dataflow::SummarySemanticsVersion::hash_bytes(b"first semantics");
        let context = crate::dataflow::SummaryContextKey::hash_bytes(b"context");
        let behavior = crate::dataflow::SummaryBehaviorKey::hash_bytes(b"behavior");
        let dependencies = base.root.artifact().key().dependencies();
        let external_compatibility =
            |schema, semantics, context, behavior, dependencies, call_behavior| {
                crate::dataflow::ExternalSummaryCompatibilityKey::new(
                    schema,
                    semantics,
                    context,
                    behavior,
                    dependencies,
                    call_behavior,
                )
            };
        let summary_for =
            |content: &[u8], compatibility: crate::dataflow::ExternalSummaryCompatibilityKey| {
                let origin = crate::dataflow::ExternalSummaryOrigin::new(
                    crate::dataflow::ExternalSummaryModelId::new("identity.guard.external")
                        .unwrap(),
                    crate::dataflow::ExternalSummaryContentHash::hash_bytes(content),
                    1,
                    false,
                )
                .unwrap();
                let base_key = base.root.artifact().key();
                let artifact_key = crate::analyzer::semantic::SemanticArtifactKey::new(
                    base_key.mount(),
                    base_key.path().clone(),
                    base_key.language(),
                    base_key.revision(),
                    base_key.adapter().clone(),
                    base_key.ir_version(),
                    base_key.configuration(),
                    compatibility.dependencies(),
                );
                let identity = crate::dataflow::ProcedureSummaryIdentity::new(
                    artifact_key,
                    base.root.semantics().locator().declaration().clone(),
                    compatibility.schema(),
                    compatibility.semantics(),
                    compatibility.context(),
                    compatibility.behavior(),
                    SummaryOrigin::External(origin),
                );
                let key =
                    crate::dataflow::ProcedureSummaryKey::try_new(identity, &[], None).unwrap();
                SemanticProcedureSummary::try_new(
                    key,
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    crate::dataflow::SummaryCompleteness::Complete,
                )
                .unwrap()
            };
        let summary_compatibility = external_compatibility(
            schema,
            semantics,
            context,
            behavior,
            dependencies,
            UnmodeledCallBehavior::default(),
        );
        let summary_a = summary_for(b"summary A", summary_compatibility);
        let fingerprint_external_summaries =
            ExternalSemanticSummarySet::try_new(vec![summary_a], summary_compatibility).unwrap();
        let external_compatibility_variants = [
            (
                "schema",
                external_compatibility(
                    crate::dataflow::SummarySchemaVersion::new(schema.get() + 1).unwrap(),
                    semantics,
                    context,
                    behavior,
                    dependencies,
                    UnmodeledCallBehavior::default(),
                ),
            ),
            (
                "semantics",
                external_compatibility(
                    schema,
                    crate::dataflow::SummarySemanticsVersion::hash_bytes(b"other semantics"),
                    context,
                    behavior,
                    dependencies,
                    UnmodeledCallBehavior::default(),
                ),
            ),
            (
                "context",
                external_compatibility(
                    schema,
                    semantics,
                    crate::dataflow::SummaryContextKey::hash_bytes(b"other context"),
                    behavior,
                    dependencies,
                    UnmodeledCallBehavior::default(),
                ),
            ),
            (
                "behavior",
                external_compatibility(
                    schema,
                    semantics,
                    context,
                    crate::dataflow::SummaryBehaviorKey::from_parts(
                        StableDigest::sha256(b"other behavior"),
                        StableDigest::from_array(*behavior.read_bytes()),
                    ),
                    dependencies,
                    UnmodeledCallBehavior::default(),
                ),
            ),
            (
                "dependencies",
                external_compatibility(
                    schema,
                    semantics,
                    context,
                    behavior,
                    crate::analyzer::semantic::DependencyFingerprint::hash_bytes(
                        b"other dependencies",
                    ),
                    UnmodeledCallBehavior::default(),
                ),
            ),
            (
                "unmodeled_call_behavior",
                external_compatibility(
                    schema,
                    semantics,
                    context,
                    behavior,
                    dependencies,
                    UnmodeledCallBehavior::Optimistic,
                ),
            ),
            (
                "behavior_read",
                external_compatibility(
                    schema,
                    semantics,
                    context,
                    crate::dataflow::SummaryBehaviorKey::from_parts(
                        behavior.digest(),
                        StableDigest::sha256(b"other behavior read"),
                    ),
                    dependencies,
                    UnmodeledCallBehavior::default(),
                ),
            ),
        ];
        let external_set_for =
            |compatibility| ExternalSemanticSummarySet::try_new(Vec::new(), compatibility).unwrap();
        let external_compatibility_sets = external_compatibility_variants
            .into_iter()
            .map(|(name, compatibility)| (name, external_set_for(compatibility)))
            .collect::<Vec<_>>();
        base.external_summaries = external_set_for(summary_compatibility);
        for (field, summaries) in &external_compatibility_sets {
            assert_eq!(
                summaries.fingerprint(),
                base.external_summaries.fingerprint(),
                "compatibility row {field} must keep summary content unchanged"
            );
        }
        let empty_labels = crate::taint::TaintUniverse::new(vec![
            crate::taint::SourceClassId::new("guard-label").unwrap(),
        ])
        .unwrap()
        .empty_set();

        let alternate_source = calls[1].clone();
        let alternate_status = if base.discovery_status == SemanticInputStatus::Unknown {
            SemanticInputStatus::Ambiguous
        } else {
            SemanticInputStatus::Unknown
        };
        let source_case =
            |change: Box<dyn Fn(&ValueFlowSourceSpec) -> ValueFlowSourceSpec>|
             -> Box<dyn Fn(&mut ValueFlowPlan)> {
                let original = base.sources[1].spec.clone();
                Box::new(move |plan| {
                    let changed = change(&original);
                    plan.sources[1].activation_triggers = changed.activation_triggers();
                    plan.sources[1].spec = changed;
                })
            };
        let alternate_source_carrier = base
            .carriers
            .iter()
            .find(|carrier| *carrier != &source_carrier)
            .expect("fixture has a second distinct carrier")
            .clone();
        let alternate_source_carrier_for_field = alternate_source_carrier.clone();
        let alternate_point_for_source = alternate_point.clone();
        let point_for_source_key = point.clone();
        let alternate_trigger_list_for_source = alternate_trigger_list;
        let alternate_call_for_binding = alternate_call.clone();
        let alternate_call_for_model = alternate_call.clone();
        let alternate_call_for_pair = calls[1].clone();
        let alternate_callee_for_pair = base.root.clone();
        let alternate_carrier_id = base
            .carrier_id(&alternate_source_carrier)
            .expect("second carrier has a dense ID");
        let alternate_local_point = [point.clone(), alternate_point.clone()]
            .into_iter()
            .find(|candidate| candidate != &local.point)
            .expect("fixture has a distinct existing point for the local-rule guard");
        let alternate_transfer = ValueTransfer {
            kind: TransferKind::Conversion {
                preservation: crate::analyzer::semantic::ValuePreservation::Changing,
            },
            operation: TransferOperation::None,
        };
        assert_ne!(local.transfer, Some(alternate_transfer));
        assert_ne!(local.source, local.target);
        type PlanMutation = Box<dyn Fn(&mut ValueFlowPlan)>;
        let cases: Vec<(&str, PlanMutation)> = vec![
            (
                "root",
                Box::new({
                    let second = second.clone();
                    move |plan| plan.root = second.clone()
                }),
            ),
            (
                "unmodeled_call_behavior",
                Box::new(|plan| {
                    plan.unmodeled_call_behavior = UnmodeledCallBehavior::RequireModel;
                }),
            ),
            (
                "external_summaries.fingerprint",
                Box::new(move |plan| {
                    plan.external_summaries = fingerprint_external_summaries.clone()
                }),
            ),
            (
                "external_summaries.compatibility.schema",
                Box::new({
                    let set = external_compatibility_sets[0].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.semantics",
                Box::new({
                    let set = external_compatibility_sets[1].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.context",
                Box::new({
                    let set = external_compatibility_sets[2].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.behavior",
                Box::new({
                    let set = external_compatibility_sets[3].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.dependencies",
                Box::new({
                    let set = external_compatibility_sets[4].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.unmodeled_call_behavior",
                Box::new({
                    let set = external_compatibility_sets[5].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.behavior_read",
                Box::new({
                    let set = external_compatibility_sets[6].1.clone();
                    move |plan| plan.external_summaries = set.clone()
                }),
            ),
            (
                "curated_call_models.call",
                Box::new(move |plan| {
                    plan.curated_call_models = vec![ValueFlowCuratedCallModel::new(
                        alternate_call_for_model.clone(),
                        model.clone(),
                    )]
                    .into_boxed_slice();
                }),
            ),
            (
                "curated_call_models.fingerprint",
                Box::new(move |plan| {
                    plan.curated_call_models = vec![ValueFlowCuratedCallModel::new(
                        call.clone(),
                        alternate_model.clone(),
                    )]
                    .into_boxed_slice();
                }),
            ),
            (
                "carrier_keys",
                Box::new(move |plan| {
                    plan.carrier_keys[local_source.index()] = alternate_key.clone();
                }),
            ),
            (
                "local_rules.point",
                Box::new({
                    let alternate_local_point = alternate_local_point.clone();
                    move |plan| plan.local_rules[0].point = alternate_local_point.clone()
                }),
            ),
            (
                "local_rules.event_index",
                Box::new(|plan| plan.local_rules[0].event_index += 1),
            ),
            (
                "local_rules.kind",
                Box::new(|plan| {
                    plan.local_rules[0].kind =
                        if plan.local_rules[0].kind == ValueFlowRelationKind::Assignment {
                            ValueFlowRelationKind::OwnershipUnknown
                        } else {
                            ValueFlowRelationKind::Assignment
                        };
                }),
            ),
            (
                "local_rules.transfer",
                Box::new(move |plan| plan.local_rules[0].transfer = Some(alternate_transfer)),
            ),
            (
                "local_rules.source",
                Box::new(|plan| {
                    plan.local_rules[0].source = plan.local_rules[0].target;
                }),
            ),
            (
                "local_rules.target",
                Box::new(move |plan| plan.local_rules[0].target = local_source),
            ),
            (
                "local_rules.proof",
                Box::new(|plan| {
                    plan.local_rules[0].proof = ProofStatus::Unproven("guard".into());
                }),
            ),
            (
                "local_rules.completeness",
                Box::new(|plan| {
                    plan.local_rules[0].completeness =
                        EvidenceCompleteness::Partial("guard".into());
                }),
            ),
            (
                "local_rules.policy_local",
                Box::new(|plan| {
                    plan.local_rules[0].policy_local = !plan.local_rules[0].policy_local
                }),
            ),
            (
                "local_rules.strong_update",
                Box::new(|plan| {
                    plan.local_rules[0].strong_update = !plan.local_rules[0].strong_update
                }),
            ),
            (
                "local_rules.direct_cell_overwrite",
                Box::new(|plan| {
                    plan.local_rules[0].direct_cell_overwrite =
                        !plan.local_rules[0].direct_cell_overwrite;
                }),
            ),
            (
                "local_rules.joins_same_event_alternative",
                Box::new(|plan| {
                    plan.local_rules[0].joins_same_event_alternative =
                        !plan.local_rules[0].joins_same_event_alternative;
                }),
            ),
            (
                "contextual_bindings",
                Box::new(|plan| plan.contextual_bindings = !plan.contextual_bindings),
            ),
            (
                "call_rules.context",
                Box::new({
                    let context_call = alternate_call.clone();
                    move |plan| {
                        plan.call_rules[0].context = OracleCallContext::bounded(
                            vec![context_call.clone()],
                            crate::analyzer::semantic::OracleLimits::default(),
                        );
                    }
                }),
            ),
            (
                "call_rules.call",
                Box::new(move |plan| plan.call_rules[0].call = alternate_call.clone()),
            ),
            (
                "call_rules.callee",
                Box::new(move |plan| plan.call_rules[0].callee = plan.root.clone()),
            ),
            (
                "call_rules.kind",
                Box::new(|plan| plan.call_rules[0].kind = CallFlowRuleKind::NormalReturn),
            ),
            (
                "call_rules.transfer",
                Box::new(|plan| {
                    plan.call_rules[0].transfer = Some(ValueTransfer {
                        kind: TransferKind::Copy,
                        operation: TransferOperation::None,
                    });
                }),
            ),
            (
                "call_rules.source",
                Box::new(|plan| plan.call_rules[0].source = plan.call_rules[0].target),
            ),
            (
                "call_rules.target",
                Box::new(move |plan| plan.call_rules[0].target = local_source),
            ),
            (
                "call_rules.proof",
                Box::new(|plan| plan.call_rules[0].proof = ProofStatus::Unproven("guard".into())),
            ),
            (
                "call_rules.completeness",
                Box::new(|plan| {
                    plan.call_rules[0].completeness = EvidenceCompleteness::Partial("guard".into());
                }),
            ),
            (
                "summary_location_bindings.call",
                Box::new(move |plan| {
                    plan.summary_location_bindings[0].call = alternate_call_for_binding.clone();
                }),
            ),
            (
                "summary_location_bindings.port",
                Box::new(|plan| plan.summary_location_bindings[0].port = SummaryPort::Receiver),
            ),
            (
                "summary_location_bindings.carrier",
                Box::new(|plan| plan.summary_location_bindings[0].carrier = None),
            ),
            (
                "sources.dispatch_obligations",
                Box::new(move |plan| {
                    let spec = plan.sources[1].spec.clone();
                    plan.sources[1].spec = ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        spec.point().clone(),
                        spec.phase(),
                        spec.carrier().clone(),
                        spec.proof().clone(),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(vec![alternate_source.clone()].into_boxed_slice());
                }),
            ),
            (
                "sources.bound_carrier",
                Box::new(move |plan| plan.sources[1].carrier = alternate_carrier_id),
            ),
            (
                "sources.key",
                source_case(Box::new(move |spec| {
                    ValueFlowSourceSpec::new(
                        ValueFlowEventKey::at_point(
                            &point_for_source_key,
                            2,
                            ValueFlowEventKind::Source,
                        )
                        .expect("alternate source key is valid"),
                        spec.point().clone(),
                        spec.phase(),
                        spec.carrier().clone(),
                        spec.proof().clone(),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "sources.point",
                source_case(Box::new(move |spec| {
                    ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        alternate_point_for_source.clone(),
                        spec.phase(),
                        spec.carrier().clone(),
                        spec.proof().clone(),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "sources.phase",
                source_case(Box::new(|spec| {
                    ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        spec.point().clone(),
                        ValueFlowObservationPhase::AfterEffects,
                        spec.carrier().clone(),
                        spec.proof().clone(),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "sources.spec_carrier",
                source_case(Box::new(move |spec| {
                    ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        spec.point().clone(),
                        spec.phase(),
                        alternate_source_carrier_for_field.clone(),
                        spec.proof().clone(),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "sources.proof",
                source_case(Box::new(|spec| {
                    ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        spec.point().clone(),
                        spec.phase(),
                        spec.carrier().clone(),
                        ProofStatus::Unproven("guard".into()),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "sources.completeness",
                source_case(Box::new(|spec| {
                    ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        spec.point().clone(),
                        spec.phase(),
                        spec.carrier().clone(),
                        spec.proof().clone(),
                        EvidenceCompleteness::Partial("guard".into()),
                    )
                    .when_sources_reach(spec.activation_triggers().expect("conditional source"))
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "sources.activation_triggers",
                source_case(Box::new(move |spec| {
                    ValueFlowSourceSpec::new(
                        spec.key().clone(),
                        spec.point().clone(),
                        spec.phase(),
                        spec.carrier().clone(),
                        spec.proof().clone(),
                        spec.completeness().clone(),
                    )
                    .when_sources_reach(alternate_trigger_list_for_source)
                    .requiring_dispatches(spec.dispatch_obligations().to_vec().into_boxed_slice())
                })),
            ),
            (
                "edge_kills.labels",
                Box::new(move |plan| plan.edge_kills[0].labels = Some(empty_labels.clone())),
            ),
            (
                "edge_kills.point",
                Box::new({
                    let alternate_point = alternate_point.clone();
                    move |plan| plan.edge_kills[0].point = alternate_point.clone()
                }),
            ),
            (
                "edge_kills.target",
                Box::new(move |plan| plan.edge_kills[0].target = point.id()),
            ),
            (
                "edge_kills.kind",
                Box::new(|plan| {
                    plan.edge_kills[0].kind = if plan.edge_kills[0].kind == ControlEdgeKind::Normal
                    {
                        ControlEdgeKind::ConditionalTrue
                    } else {
                        ControlEdgeKind::Normal
                    };
                }),
            ),
            (
                "edge_kills.carrier",
                Box::new(move |plan| plan.edge_kills[0].carrier = alternate_source_carrier.clone()),
            ),
            (
                "edge_kills.sources",
                Box::new(move |plan| plan.edge_kills[0].sources = alternate_trigger_list),
            ),
            (
                "snapshot_procedures",
                Box::new(|plan| {
                    plan.snapshot_procedures = plan.snapshot_procedures[..1].into();
                    plan.snapshot_selection_domains = plan.snapshot_selection_domains[..1].into();
                    plan.snapshot_discoveries = plan.snapshot_discoveries[..1].into();
                    plan.snapshot_completeness = SnapshotCompletenessIndex::new(
                        &plan.snapshot_procedures,
                        &plan.snapshot_discoveries,
                    );
                }),
            ),
            (
                "binding_pairs.call",
                Box::new(move |plan| {
                    plan.binding_pairs[0].0 = alternate_call_for_pair.clone();
                    plan.call_binding_index =
                        CallBindingIndex::new(&plan.binding_pairs, &plan.incomplete_binding_calls);
                }),
            ),
            (
                "binding_pairs.callee",
                Box::new(move |plan| {
                    plan.binding_pairs[0].1 = alternate_callee_for_pair.clone();
                    plan.call_binding_index =
                        CallBindingIndex::new(&plan.binding_pairs, &plan.incomplete_binding_calls);
                }),
            ),
            (
                "resolved_external_calls",
                Box::new(|plan| {
                    plan.resolved_external_calls = Box::new([]);
                }),
            ),
            (
                "collection_cell_calls",
                Box::new(|plan| {
                    plan.collection_cell_calls = Box::new([]);
                }),
            ),
            (
                "payload_calls.path",
                Box::new(|plan| {
                    plan.payload_calls[0].1[0] =
                        crate::analyzer::semantic::PatternProjectionStep::Tuple(1)
                }),
            ),
            (
                "payload_projections.identity",
                Box::new(|plan| {
                    plan.payload_projections[0].1 = StableDigest::sha256(b"other-projection")
                }),
            ),
            (
                "payload_calls.membership",
                Box::new(|plan| plan.payload_calls = Box::default()),
            ),
            (
                "guard_projection_mode",
                Box::new(|plan| {
                    plan.guard_projection_mode = crate::analyzer::semantic::partial_flow::GuardProjectionMode::PolicyProvedOnly
                }),
            ),
            (
                "discovery_status",
                Box::new(move |plan| plan.discovery_status = alternate_status),
            ),
            (
                "discovery_complete",
                Box::new(|plan| plan.discovery_complete = !plan.discovery_complete),
            ),
            (
                "structural_discovery_complete",
                Box::new(|plan| {
                    plan.structural_discovery_complete = !plan.structural_discovery_complete;
                }),
            ),
        ];

        let baseline = base.propagation_semantics_digest();
        for (field, mutate) in cases {
            let mut changed = base.clone();
            mutate(&mut changed);
            assert_ne!(
                baseline,
                changed.propagation_semantics_digest(),
                "written propagation input {field} must affect the stable digest"
            );
            assert!(
                !base.has_same_propagation_semantics(&changed),
                "written propagation input {field} must affect canonical equality"
            );
        }

        let exceeded = |dimension, limit, attempted| SemanticInputStatus::ExceededBudget {
            exceeded: SemanticBudgetExceeded::new(dimension, limit, attempted),
        };
        let budget = exceeded(SemanticBudgetDimension::SourceBytes, 1, 3);
        let status_cases = [
            (
                "discovery_status.capability",
                SemanticInputStatus::Unsupported {
                    capability: SemanticCapability::Calls,
                },
                SemanticInputStatus::Unsupported {
                    capability: SemanticCapability::Values,
                },
            ),
            (
                "discovery_status.exceeded.dimension",
                budget,
                exceeded(SemanticBudgetDimension::Values, 1, 3),
            ),
            (
                "discovery_status.exceeded.limit",
                budget,
                exceeded(SemanticBudgetDimension::SourceBytes, 2, 3),
            ),
            (
                "discovery_status.exceeded.attempted",
                budget,
                exceeded(SemanticBudgetDimension::SourceBytes, 1, 4),
            ),
        ];
        for (field, before, after) in status_cases {
            assert_ne!(before, after);
            let mut original = base.clone();
            original.discovery_status = before;
            let mut changed = original.clone();
            changed.discovery_status = after;
            assert_ne!(
                original.propagation_semantics_digest(),
                changed.propagation_semantics_digest(),
                "written propagation input {field} must affect the stable digest"
            );
        }
    }

    #[test]
    fn strong_update_changes_propagation_compatibility_hash() {
        let plan = value_flow_plan_from_source(
            r#"
package fixture

type box struct {
    value string
}

func run(input string) string {
    holder := &box{}
    holder.value = input
    return holder.value
}
"#,
        );
        let store = plan
            .local_rules
            .iter()
            .position(|rule| rule.kind == ValueFlowRelationKind::MemoryStore)
            .expect("fixture publishes a memory-store rule");

        let mut changed = plan.clone();
        changed.local_rules[store].strong_update = !changed.local_rules[store].strong_update;

        assert!(
            !plan.has_same_propagation_semantics(&changed),
            "strong-update eligibility changes exact propagation semantics"
        );
        assert_ne!(
            propagation_hash_trace(&plan),
            propagation_hash_trace(&changed),
            "the compatibility hash must partition every distinction enforced by exact compatibility"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#2873: snapshot incompleteness reported a later non-blocking cause"
    )]
    fn first_incomplete_cause_retains_the_blocking_semantic_gap() {
        const SOURCE: &str = r#"package fixture

import external "example.com/external"

type branch struct { leaf external.Leaf }

func run(input string) string {
    holder := branch{}
    holder.leaf.Value = input
    return holder.leaf.Value
}
"#;

        let project = InlineTestProject::with_language(Language::Go)
            .file("flow.go", SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture semantics materialize")
            .available_value()
            .cloned()
            .expect("fixture semantics remain available");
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
                    == Some("run")
            })
            .expect("fixture declares run");
        let root = artifact
            .procedure_handle(procedure.id())
            .expect("fixture procedure remains live");
        let mut budget = SemanticBudget::default();
        let snapshot_outcome = workspace
            .semantic_oracle_provider()
            .procedure_relations(
                &root,
                &OracleCallContext::empty(),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture value-flow snapshot materializes");
        let status = SemanticInputStatus::from_outcome(&snapshot_outcome);
        let snapshot = snapshot_outcome
            .available_value()
            .cloned()
            .expect("fixture value-flow snapshot remains available");
        let plan = ValueFlowPlan::try_new(
            root,
            vec![ValueFlowInput::new(snapshot, status)],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )
        .expect("fixture value-flow plan");

        assert!(
            matches!(
                plan.first_incomplete_cause(),
                Some(ValueFlowIncompleteCause::SemanticGap {
                    capability: SemanticCapability::FieldMemory,
                    status: SemanticInputStatus::Unknown,
                    ..
                })
            ),
            "the generic plan must retain the exact structured blocker: {:?}",
            plan.first_incomplete_cause()
        );
        assert_eq!(
            plan.first_incomplete_cause()
                .expect("incomplete fixture has a cause")
                .label(),
            "access-path resolution"
        );
    }

    #[test]
    fn transfer_metadata_changes_propagation_compatibility_hash() {
        use crate::analyzer::semantic::{
            TransferKind, TransferOperation, ValuePreservation, ValueTransfer,
        };

        let mut plan = value_flow_plan_from_source(
            r#"package fixture
func run() [1]int {
    first := [1]int{}
    second := first
    return second
}
"#,
        );
        let transfer = plan
            .local_rules
            .iter()
            .position(|rule| rule.transfer.is_some())
            .expect("array copy publishes transfer metadata");
        let mut changed = plan.clone();
        changed.local_rules[transfer].transfer = Some(ValueTransfer {
            kind: TransferKind::Conversion {
                preservation: ValuePreservation::Changing,
            },
            operation: TransferOperation::None,
        });

        assert!(!plan.has_same_propagation_semantics(&changed));
        assert_ne!(
            plan.propagation_semantics_digest(),
            changed.propagation_semantics_digest()
        );
        plan.local_rules[transfer].transfer = changed.local_rules[transfer].transfer;
        assert!(plan.has_same_propagation_semantics(&changed));
    }
}

fn rule_target(rule: &CallFlowRule) -> (ValueFlowCarrierId, bool) {
    (
        rule.target,
        matches!(rule.proof, ProofStatus::Proven)
            && matches!(rule.completeness, EvidenceCompleteness::Complete),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueFlowPlanError {
    InvalidLimits,
    LimitExceeded,
    ForeignWorkspace,
    InvalidEventCarrier,
    ContextSensitiveInputUnsupported,
    InvalidCallArgumentLocation,
    DuplicateEventKey,
    DuplicateLocalRule,
    InvalidEdgeKill,
    InvalidSourceActivation,
    DuplicateCallModel,
    StaleCallModel,
    StaleExternalCallResolution,
    StaleReturnedCallable,
    InvalidSummaryLocationPort,
    DuplicateSummaryLocationBinding,
    IncompatibleExternalSummary,
    ProjectedSummaryRequiresAdmission,
    IncompatibleObservationUnion,
    StableCarrierCollision,
    CarrierIdOverflow,
    SourceIdOverflow,
    SinkIdOverflow,
    MissingCarrier,
    Model(ValueFlowModelError),
}

impl fmt::Display for ValueFlowPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLimits => formatter.write_str("invalid value-flow plan limits"),
            Self::LimitExceeded => formatter.write_str("value-flow plan limit exceeded"),
            Self::ForeignWorkspace => {
                formatter.write_str("value-flow input belongs to another workspace mount")
            }
            Self::InvalidEventCarrier => {
                formatter.write_str("value-flow event carrier belongs to another procedure")
            }
            Self::ContextSensitiveInputUnsupported => formatter.write_str(
                "context-sensitive oracle input cannot be flattened into a value-flow plan",
            ),
            Self::InvalidCallArgumentLocation => {
                formatter.write_str("call argument contains an invalid abstract location")
            }
            Self::DuplicateEventKey => formatter.write_str("duplicate value-flow event key"),
            Self::DuplicateLocalRule => {
                formatter.write_str("duplicate policy-local value-flow rule")
            }
            Self::InvalidEdgeKill => {
                formatter.write_str("value-flow edge kill names an absent edge, source, or carrier")
            }
            Self::InvalidSourceActivation => formatter
                .write_str("value-flow source activation names an empty or absent trigger source"),
            Self::DuplicateCallModel => {
                formatter.write_str("multiple curated call models target the same call site")
            }
            Self::StaleCallModel => formatter.write_str("curated call model targets a stale call"),
            Self::StaleExternalCallResolution => {
                formatter.write_str("resolved external call targets a stale call")
            }
            Self::StaleReturnedCallable => {
                formatter.write_str("returned callable provenance names a stale producing call")
            }
            Self::InvalidSummaryLocationPort => {
                formatter.write_str("summary location binding requires a heap or capture port")
            }
            Self::DuplicateSummaryLocationBinding => formatter
                .write_str("multiple summary location bindings target the same call and port"),
            Self::ProjectedSummaryRequiresAdmission => {
                formatter.write_str("projected summaries must be supplied before carrier admission")
            }
            Self::IncompatibleExternalSummary => formatter
                .write_str("external summaries are incompatible with the active analysis contract"),
            Self::IncompatibleObservationUnion => {
                formatter.write_str("value-flow observations have different propagation semantics")
            }
            Self::StableCarrierCollision => {
                formatter.write_str("distinct value-flow carriers share one stable key")
            }
            Self::CarrierIdOverflow => formatter.write_str("value-flow carrier ID overflow"),
            Self::SourceIdOverflow => formatter.write_str("value-flow source ID overflow"),
            Self::SinkIdOverflow => formatter.write_str("value-flow sink ID overflow"),
            Self::MissingCarrier => formatter.write_str("value-flow plan carrier is missing"),
            Self::Model(error) => error.fmt(formatter),
        }
    }
}

impl Error for ValueFlowPlanError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Model(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ValueFlowModelError> for ValueFlowPlanError {
    fn from(error: ValueFlowModelError) -> Self {
        Self::Model(error)
    }
}

/// Whether a dispatch boundary of a resolved external constructor call closes
/// with no authored summary: the boundary names an exact external class
/// identity. [`ValueFlowPlan::resolved_constructor_boundary`] and the taint
/// composition's per-call answer both read this rule.
pub fn closes_as_resolved_constructor(kind: &DispatchBoundaryKind) -> bool {
    matches!(
        kind,
        DispatchBoundaryKind::External(Some(_)) | DispatchBoundaryKind::Unmaterialized(_)
    )
}

fn validate_external_summaries(
    summaries: &ExternalSemanticSummarySet,
    root: &ProcedureHandle,
    behavior: UnmodeledCallBehavior,
) -> Result<(), ValueFlowPlanError> {
    if summaries.compatibility().is_some_and(|key| {
        key.unmodeled_call_behavior() != behavior
            || key.dependencies() != root.artifact().key().dependencies()
    }) {
        return Err(ValueFlowPlanError::IncompatibleExternalSummary);
    }
    Ok(())
}

fn has_endpoint_projections(summaries: &ExternalSemanticSummarySet) -> bool {
    summaries.entries().any(|(_, summary)| {
        summary.transfers().iter().any(|transfer| {
            transfer.input().projection().is_some() || transfer.exit().port().projection().is_some()
        })
    })
}

fn carrier_location(
    carrier: &ValueFlowCarrier,
    max_access_path: usize,
) -> Result<AbstractLocation, ValueFlowPlanError> {
    let limits = call_location_oracle_limits(max_access_path);
    match carrier {
        ValueFlowCarrier::Value(value) => value_location(value, limits),
        ValueFlowCarrier::Port(port) => port_location(port, limits),
        ValueFlowCarrier::Location(location) => Ok((**location).clone()),
    }
}

fn project_carrier(
    carrier: &ValueFlowCarrier,
    suffix: &[AccessSelector],
    max_access_path: usize,
) -> Result<ValueFlowCarrier, ValueFlowPlanError> {
    if suffix.is_empty() {
        return Ok(carrier.clone());
    }
    let location = carrier_location(carrier, max_access_path)?;
    let selectors = location
        .path()
        .selectors()
        .iter()
        .chain(suffix)
        .cloned()
        .collect::<Vec<_>>();
    let selector_count = selectors.len();
    let tail = if location.path().tail() == AccessPathTail::Summary
        || suffix
            .iter()
            .any(|selector| matches!(selector, AccessSelector::Index(IndexSelector::Any)))
    {
        AccessPathTail::Summary
    } else {
        AccessPathTail::Exact
    };
    let path = AccessPath::bounded(
        location.path().root().clone(),
        selectors,
        tail,
        call_location_oracle_limits(max_access_path),
    )
    .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    if path.selectors().len() != selector_count
        || (tail == AccessPathTail::Exact && !path.is_exact())
    {
        return Err(ValueFlowPlanError::LimitExceeded);
    }
    let projected = AbstractLocation::new(location.object().clone(), path)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    Ok(ValueFlowCarrier::Location(Box::new(projected)))
}

/// Project an admitted shared typed path onto an existing carrier.
pub fn projected_summary_carrier(
    call: &CallSiteHandle,
    base: ValueFlowCarrier,
    path: &crate::analyzer::semantic_model::SummaryEndpointPath,
    max_access_path: usize,
) -> Result<ValueFlowCarrier, ValueFlowPlanError> {
    use crate::analyzer::semantic::partial_flow::{HeapSelector, PartialFlowPort};
    let Some(PartialFlowPort::Heap { selectors, .. }) = crate::project_summary_endpoint(
        call.procedure().semantics().locator(),
        PartialFlowPort::CallResult {
            call: call.id(),
            ordinal: None,
        },
        Some(path),
    ) else {
        return Err(ValueFlowPlanError::InvalidSummaryLocationPort);
    };
    let selectors = selectors
        .iter()
        .map(|selector| match selector {
            HeapSelector::Field(locator) => crate::analyzer::semantic::ScopedSemanticLocator::new(
                call.procedure().artifact().clone(),
                locator.clone(),
            )
            .map(AccessSelector::Field)
            .map_err(|_| ValueFlowPlanError::InvalidSummaryLocationPort),
            HeapSelector::AnyIndex => Ok(AccessSelector::Index(IndexSelector::Any)),
            _ => Err(ValueFlowPlanError::InvalidSummaryLocationPort),
        })
        .collect::<Result<Vec<_>, _>>()?;
    project_carrier(&base, &selectors, max_access_path)
}

fn boundary_calls(boundary: &DispatchBoundary) -> impl Iterator<Item = &CallSiteHandle> {
    boundary
        .provenance
        .iter()
        .filter_map(|relation| match relation.owner() {
            crate::analyzer::semantic::OracleRelationOwner::Dispatch(call) => Some(call),
            _ => None,
        })
}

/// A projected read consumes the named component, not the whole operand. The
/// snapshot's generic consumption collapse would otherwise join other variants
/// into that operand before the model gets to select its input.
fn projected_model_read_collapse(
    relation: &crate::analyzer::semantic::ValueFlowRelation,
    boundaries: &[DispatchBoundary],
    summaries: &ExternalSemanticSummarySet,
) -> bool {
    if relation.kind != ValueFlowRelationKind::ContainerCollapse {
        return false;
    }
    boundaries.iter().any(|boundary| {
        let Some((summary, mapping)) = summaries.summary_for_boundary(&boundary.kind) else {
            return false;
        };
        let Some(target) = boundary.target_locator() else {
            return false;
        };
        boundary_calls(boundary).any(|call| {
            let Some(row) = call.procedure().semantics().call_site(call.id()) else {
                return false;
            };
            if call.procedure() != relation.point.procedure() || row.point != relation.point.id() {
                return false;
            }
            let binding = SummaryCallBinding::new(target, mapping);
            summary.transfers().iter().any(|transfer| {
                transfer.input().projection().is_some()
                    && call_port_value(call, transfer.input(), binding, false).is_some_and(
                        |value| {
                            ValueFlowCarrier::for_value(value)
                                == ValueFlowCarrier::from(&relation.target)
                        },
                    )
            })
        })
    })
}

/// Replace one exact path prefix, retaining its component suffix. This is also
/// the matching rule used by the backward summary reader.
fn substitute_carrier_prefix(
    observed: &ValueFlowCarrier,
    from: &ValueFlowCarrier,
    to: &ValueFlowCarrier,
    max_access_path: usize,
) -> Result<Option<ValueFlowCarrier>, ValueFlowPlanError> {
    if observed == from {
        return Ok(Some(to.clone()));
    }
    let observed = carrier_location(observed, max_access_path)?;
    let from = carrier_location(from, max_access_path)?;
    if !observed.path().is_exact()
        || !from.path().is_exact()
        || observed.path().root() != from.path().root()
    {
        return Ok(None);
    }
    // Canonical Rust field locators are artifact-independent. Compare their
    // existing heap spelling, as field reads do, rather than their temporary
    // ScopedSemanticLocator materializations from different procedures.
    let Some(suffix) = crate::semantic_summary::substitute_projection_prefix(
        &crate::analyzer::semantic::partial_flow::heap_selectors(observed.path().selectors()),
        &crate::analyzer::semantic::partial_flow::heap_selectors(from.path().selectors()),
        &[],
    ) else {
        return Ok(None);
    };
    let suffix = observed.path().selectors()[observed.path().selectors().len() - suffix.len()..]
        .iter()
        .map(|selector| {
            to.procedure().map_or_else(
                || selector.clone(),
                |procedure| match selector {
                    AccessSelector::Field(field)
                        if field.locator().is_artifact_independent_field() =>
                    {
                        selector.clone()
                    }
                    _ => caller_member_selector(selector, procedure),
                },
            )
        })
        .collect::<Vec<_>>();
    project_carrier(to, &suffix, max_access_path).map(Some)
}

/// Construction admission shared by all retained relation families. A separate
/// instance bounds temporary global-closure memberships using the same limit.
struct PlanRelationAdmission {
    limit: usize,
    count: usize,
    #[cfg(test)]
    materialized_call_rules: usize,
    #[cfg(test)]
    relation_carrier_candidates: usize,
    #[cfg(test)]
    materialized_memberships: usize,
    #[cfg(test)]
    refused: usize,
}

impl PlanRelationAdmission {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            count: 0,
            #[cfg(test)]
            materialized_call_rules: 0,
            #[cfg(test)]
            relation_carrier_candidates: 0,
            #[cfg(test)]
            materialized_memberships: 0,
            #[cfg(test)]
            refused: 0,
        }
    }

    fn admit(&mut self, count: usize) -> Result<(), ValueFlowPlanError> {
        if count > self.limit - self.count {
            #[cfg(test)]
            {
                self.refused += 1;
            }
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        self.count += count;
        Ok(())
    }

    fn appended_relation_carriers(&mut self, count: usize) {
        #[cfg(test)]
        {
            self.relation_carrier_candidates += count;
        }
        #[cfg(not(test))]
        let _count = count;
    }

    fn materialized_call_rule(&mut self) {
        #[cfg(test)]
        {
            self.materialized_call_rules += 1;
        }
    }
}

/// Borrow both endpoints until the retaining sink has admitted the rule.
struct CallLocationRule<'a> {
    bindings: &'a CallBindings,
    kind: CallFlowRuleKind,
    source: &'a AbstractLocation,
    target: &'a AbstractLocation,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
}

impl CallLocationRule<'_> {
    fn into_owned(self, admission: &mut PlanRelationAdmission) -> PendingCallFlowRule {
        admission.materialized_call_rule();
        PendingCallFlowRule {
            context: self.bindings.context().clone(),
            call: self.bindings.call().clone(),
            callee: self.bindings.callee().clone(),
            kind: self.kind,
            source: ValueFlowCarrier::Location(Box::new(self.source.clone())),
            target: ValueFlowCarrier::Location(Box::new(self.target.clone())),
            proof: self.proof,
            completeness: self.completeness,
        }
    }
}

trait CallLocationRuleSink {
    fn push(&mut self, rule: CallLocationRule<'_>) -> Result<(), ValueFlowPlanError>;
}

struct InitialCallLocationRules<'a> {
    rules: &'a mut Vec<PendingCallFlowRule>,
    admission: &'a mut PlanRelationAdmission,
}

impl CallLocationRuleSink for InitialCallLocationRules<'_> {
    fn push(&mut self, rule: CallLocationRule<'_>) -> Result<(), ValueFlowPlanError> {
        self.admission.admit(1)?;
        self.rules.push(rule.into_owned(self.admission));
        Ok(())
    }
}

struct EndpointCallLocationRules<'a> {
    rules: &'a mut Vec<PendingCallFlowRule>,
    seen: &'a mut HashSet<PendingCallFlowRule>,
    admission: &'a mut PlanRelationAdmission,
}

impl CallLocationRuleSink for EndpointCallLocationRules<'_> {
    fn push(&mut self, rule: CallLocationRule<'_>) -> Result<(), ValueFlowPlanError> {
        // One temporary is sufficient for full rule equality, including proof
        // and completeness. Never retain an unbounded round of additions.
        let rule = rule.into_owned(self.admission);
        if self.seen.contains(&rule) {
            return Ok(());
        }
        self.admission.admit(1)?;
        self.seen.insert(rule.clone());
        self.rules.push(rule);
        Ok(())
    }
}

/// Observe every generated writeback, including a rule already admitted in a
/// prior endpoint round. Deduplication must not change completeness evidence.
struct WritebackCallLocationRules<'a, Sink> {
    output: &'a mut Sink,
    formals: &'a [FormalLocationCarrier],
    snapshot: Option<&'a ValueFlowSnapshot>,
    reached: Vec<bool>,
}

impl<Sink: CallLocationRuleSink> CallLocationRuleSink for WritebackCallLocationRules<'_, Sink> {
    fn push(&mut self, rule: CallLocationRule<'_>) -> Result<(), ValueFlowPlanError> {
        for (index, formal) in self.formals.iter().enumerate() {
            if &formal.origin.location == rule.source
                && self.snapshot.is_some_and(|snapshot| {
                    snapshot.relations().iter().any(|relation| {
                        matches!(
                            relation.kind,
                            ValueFlowRelationKind::MemoryLoad | ValueFlowRelationKind::MemoryStore
                        ) && [&relation.source, &relation.target]
                            .into_iter()
                            .any(|endpoint| {
                                matches!(endpoint, ValueFlowEndpoint::Location(location)
                                if location.as_ref() == rule.target)
                            })
                    })
                })
            {
                self.reached[index] = true;
            }
        }
        self.output.push(rule)
    }
}

type PendingProjectionRule = (
    crate::analyzer::semantic::ValueFlowRelation,
    ValueFlowCarrier,
    ValueFlowCarrier,
);

#[derive(Default)]
struct EndpointProjectionAdmission {
    rules: Vec<PendingProjectionRule>,
    incomplete_bindings: Vec<(CallSiteHandle, ProcedureHandle)>,
}

/// Demand exact paths backwards before assigning dense IDs. A native copy or
/// load contributes a rule only for a demanded component; a model contributes
/// topology only and remains interpreted with its original evidence at runtime.
/// No whole enum is tainted merely because one payload was produced.
#[allow(clippy::too_many_arguments)]
fn admit_endpoint_projection_carriers<'snapshot>(
    snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
    summaries: &ExternalSemanticSummarySet,
    boundaries: &[DispatchBoundary],
    resolved_external_calls: &[CallSiteHandle],
    carriers: &mut Vec<ValueFlowCarrier>,
    limits: ValueFlowPlanLimits,
    bindings: &[ValueFlowInput<CallBindings>],
    call_storage_indexes: &HashMap<ProcedureHandle, CallStorageRelationIndex>,
    caller_origins: &mut CallerOriginIndexes<'snapshot>,
    pending_calls: &mut Vec<PendingCallFlowRule>,
    relation_admission: &mut PlanRelationAdmission,
) -> Result<EndpointProjectionAdmission, ValueFlowPlanError> {
    if !has_endpoint_projections(summaries) {
        return Ok(EndpointProjectionAdmission::default());
    }
    let mut incomplete_bindings = Vec::new();
    let mut model_edges = Vec::new();
    for boundary in boundaries {
        let Some((summary, mapping)) = summaries.summary_for_boundary(&boundary.kind) else {
            continue;
        };
        let Some(target) = boundary.target_locator() else {
            continue;
        };
        let binding = SummaryCallBinding::new(target, mapping);
        for call in boundary_calls(boundary) {
            let constructor = resolved_external_calls.contains(call);
            for transfer in summary.transfers() {
                let endpoints = [transfer.input(), transfer.exit().port()].map(|port| {
                    let Some(base) = call_port_value(call, port, binding, constructor)
                        .map(ValueFlowCarrier::for_value)
                    else {
                        return Ok(None);
                    };
                    match port.projection() {
                        Some(path) => {
                            projected_summary_carrier(call, base, path, limits.max_access_path)
                                .map(Some)
                        }
                        None => Ok(Some(base)),
                    }
                });
                let [source, target] = endpoints;
                if let (Some(source), Some(target)) = (source?, target?) {
                    carriers.extend([source.clone(), target.clone()]);
                    model_edges.push((source, target, transfer.preserves_member_contents()));
                }
            }
        }
    }
    for input in bindings {
        visit_call_rule_bindings(input.value(), |_, source, target, _, _, transfer| {
            if transfer.is_none_or(ValueTransfer::preserves_member_contents) {
                model_edges.push((source, target, true));
            }
            Ok(())
        })?;
    }
    let mut targets: HashMap<AccessPathRoot, Vec<usize>> = HashMap::default();
    let relations = snapshots
        .iter()
        .flat_map(|input| input.value().relations())
        .filter(|relation| {
            !matches!(
                relation.kind,
                ValueFlowRelationKind::ContainerCollapse
                    | ValueFlowRelationKind::Allocation
                    | ValueFlowRelationKind::LanguageDefined
            ) && !relation_discards_copied_contents(relation)
        })
        .collect::<Vec<_>>();
    for (index, relation) in relations.iter().enumerate() {
        let target = carrier_location(
            &ValueFlowCarrier::from(&relation.target),
            limits.max_access_path,
        )?;
        targets
            .entry(target.path().root().clone())
            .or_default()
            .push(index);
    }
    let mut models_by_target: HashMap<AccessPathRoot, Vec<usize>> = HashMap::default();
    for (index, (_, target, _)) in model_edges.iter().enumerate() {
        let location = carrier_location(target, limits.max_access_path)?;
        models_by_target
            .entry(location.path().root().clone())
            .or_default()
            .push(index);
    }
    let mut pending = Vec::new();
    let mut seen = HashSet::default();
    let mut queue = std::collections::VecDeque::new();
    for carrier in carriers.iter() {
        if matches!(carrier, ValueFlowCarrier::Location(location) if location.path().is_exact())
            && seen.insert(carrier.clone())
        {
            queue.push_back(carrier.clone());
        }
    }
    let mut work = 0usize;
    let mut seen_calls = pending_calls.iter().cloned().collect::<HashSet<_>>();
    loop {
        while let Some(demand) = queue.pop_front() {
            let location = carrier_location(&demand, limits.max_access_path)?;
            for index in targets.get(location.path().root()).into_iter().flatten() {
                work += 1;
                if work > limits.max_relations {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let relation = relations[*index];
                let target = ValueFlowCarrier::from(&relation.target);
                let source = ValueFlowCarrier::from(&relation.source);
                if let Some(projected) =
                    substitute_carrier_prefix(&demand, &target, &source, limits.max_access_path)?
                {
                    if projected == source && demand == target {
                        continue;
                    }
                    relation_admission.admit(1)?;
                    pending.push((relation.clone(), projected.clone(), demand.clone()));
                    if seen.insert(projected.clone()) {
                        if seen.len() > limits.max_carriers {
                            return Err(ValueFlowPlanError::LimitExceeded);
                        }
                        carriers.push(projected.clone());
                        queue.push_back(projected);
                    }
                }
            }
            for index in models_by_target
                .get(location.path().root())
                .into_iter()
                .flatten()
            {
                work += 1;
                if work > limits.max_relations {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let (source, target, preserves_contents) = &model_edges[*index];
                if !preserves_contents && &demand != target {
                    continue;
                }
                if let Some(projected) =
                    substitute_carrier_prefix(&demand, target, source, limits.max_access_path)?
                    && seen.insert(projected.clone())
                {
                    if seen.len() > limits.max_carriers {
                        return Err(ValueFlowPlanError::LimitExceeded);
                    }
                    carriers.push(projected.clone());
                    queue.push_back(projected);
                }
            }
        }
        let before = pending_calls.len();
        for input in bindings {
            let mut output = EndpointCallLocationRules {
                rules: &mut *pending_calls,
                seen: &mut seen_calls,
                admission: &mut *relation_admission,
            };
            if !append_projected_call_location_rules(
                input.value(),
                snapshots,
                call_storage_indexes,
                limits,
                caller_origins,
                &mut output,
                carriers,
            )? {
                // Keep the existing incomplete boundary and any proven
                // positive rules. An unrelated conversion must not discard
                // the rest of a model-aware plan.
                let binding = input.value();
                if !incomplete_bindings
                    .iter()
                    .any(|(call, _)| call == binding.call())
                {
                    incomplete_bindings.push((binding.call().clone(), binding.callee().clone()));
                }
            }
        }
        for rule in &pending_calls[before..] {
            for carrier in [&rule.source, &rule.target] {
                if seen.insert(carrier.clone()) {
                    if seen.len() > limits.max_carriers {
                        return Err(ValueFlowPlanError::LimitExceeded);
                    }
                    carriers.push(carrier.clone());
                    queue.push_back(carrier.clone());
                }
            }
            let target = carrier_location(&rule.target, limits.max_access_path)?;
            models_by_target
                .entry(target.path().root().clone())
                .or_default()
                .push(model_edges.len());
            model_edges.push((rule.source.clone(), rule.target.clone(), true));
        }
        if queue.is_empty() {
            break;
        }
    }
    Ok(EndpointProjectionAdmission {
        rules: pending,
        incomplete_bindings,
    })
}

/// The call's live value for one summary port. `None` means the port names no
/// value at this call at all. A receiver port of a resolved external
/// constructor, which has no receiver, is the constructed result.
fn call_port_value(
    call: &CallSiteHandle,
    port: &SummaryPort,
    actual_to_formal: SummaryCallBinding<'_>,
    resolved_external_constructor: bool,
) -> Option<crate::analyzer::semantic::ValueHandle> {
    let row = call.procedure().semantics().call_site(call.id())?;
    let value = match port.root() {
        SummaryPort::Receiver => match actual_to_formal.receiver_value(call).or(row.receiver) {
            Some(receiver) => receiver,
            None if resolved_external_constructor => row.result?,
            None => return None,
        },
        SummaryPort::Parameter(formal) => actual_to_formal.parameter_value(call, *formal)?,
        SummaryPort::NormalReturn if actual_to_formal.is_receiver_adjustment() => {
            actual_to_formal.receiver_value(call).or(row.receiver)?
        }
        SummaryPort::NormalReturn => row.result?,
        SummaryPort::IndexedNormalReturn(index) => row.normal_result(*index as usize)?,
        SummaryPort::ExceptionalReturn => row.thrown?,
        SummaryPort::Capture(_) | SummaryPort::Heap(_) => return None,
        SummaryPort::Projected { .. } => unreachable!("summary projection roots cannot be nested"),
    };
    call.procedure().value_handle(value)
}

/// The closure an authored-complete external summary gives the dispatch arm
/// of `call` that names `target`, under the guards both engines apply
/// ([`ValueFlowPlan::authored_arm_closures`] explains them): the summary is
/// authored and complete, a receiver-bearing target carries a
/// `covers_overrides` claim unless `exact_external_receiver` proves the
/// receiver class, and `bindable` accepts its transfers at the call. The
/// caller checks the call context and that the call has no analyzed callee.
fn authored_summary_closure(
    call: &CallSiteHandle,
    context: &OracleCallContext,
    target: &SemanticLocator,
    summaries: &ExternalSemanticSummarySet,
    exact_external_receiver: bool,
    bindable: impl FnOnce(&[SummaryTransfer], SummaryCallBinding<'_>) -> bool,
) -> Option<AuthoredArmClosure> {
    let (summary, call_shape) = summaries.summary_and_actual_to_formal_for(target)?;
    let SummaryOrigin::External(origin) = summary.key().identity().origin() else {
        // An inferred summary is derived from a body Bifrost read, so it is
        // not an authored claim and has no authored identity to record.
        return None;
    };
    // #2371: receiver-bearing calls need an explicit claim about every
    // implementation. A receiverless target has no implementations selected
    // by override dispatch, so its complete summary already describes the
    // entire target set. An exact Python receiver proof names the class
    // whose C3 lookup selected this declaration and ruled out workspace
    // replacement, so it closes the receiver override set for this call.
    let target_has_receiver = target
        .declaration()
        .segments()
        .last()
        .is_some_and(|segment| segment.kind() == DeclarationSegmentKind::Method);
    if (brokk_bifrost_analysis::analyzer::semantic_model::model::target_needs_override_claim(
        target_has_receiver,
        exact_external_receiver,
    ) && !origin.covers_overrides())
        || !summary.completeness().is_complete()
        || !bindable(
            summary.transfers(),
            SummaryCallBinding::new(target, call_shape),
        )
    {
        return None;
    }
    Some(AuthoredArmClosure {
        call: call.clone(),
        context: context.clone(),
        target: target.clone(),
        origin: origin.clone(),
    })
}

/// The authored-complete external summaries that close one call's dispatch
/// boundaries, for an engine that solves no result and holds no region plan:
/// the taint composition, which answers models per call. `kinds` are the
/// boundary kinds of the call's own dispatch, `summaries` the summaries bound
/// for the targets they name, and `resolved_external` whether the call is an
/// exact resolved external call. These are the closures
/// [`ValueFlowPlan::authored_arm_closures`] records for the same call in the
/// empty context: a named target is closed by its own summary, and a
/// residual `Unresolved` arm by the summary of a sibling named target. The
/// caller asks only for a call with no analyzed callee.
///
/// The composition carries every value of the call as a port, so a transfer
/// binds when its input is a vacuous constant, an omitted argument of a
/// resolved external call, or a value whose output port names a value too,
/// as a plan binds an input it holds a carrier for.
pub fn authored_call_closures(
    call: &CallSiteHandle,
    kinds: &[&DispatchBoundaryKind],
    summaries: &ExternalSemanticSummarySet,
    resolved_external: bool,
) -> Vec<AuthoredArmClosure> {
    let context = OracleCallContext::empty();
    let bindable = |transfers: &[SummaryTransfer], actual_to_formal: SummaryCallBinding<'_>| {
        if call.procedure().semantics().call_site(call.id()).is_none() {
            return false;
        }
        transfers.iter().all(|transfer| {
            let input = transfer.input();
            let value_kind = match input {
                SummaryPort::Parameter(formal) => actual_to_formal
                    .parameter_value(call, *formal)
                    .and_then(|value| call.procedure().semantics().value(value))
                    .map(|value| &value.kind),
                _ => None,
            };
            let omitted = resolved_external
                && matches!(input, SummaryPort::Parameter(formal)
                    if actual_to_formal.omits_formal(call, *formal));
            let bound = omitted
                || carrierless_summary_input_is_vacuous(input, value_kind)
                || (call_port_value(call, input, actual_to_formal, resolved_external).is_some()
                    && call_port_value(
                        call,
                        transfer.exit().port(),
                        actual_to_formal,
                        resolved_external,
                    )
                    .is_some());
            transfer.evidence().is_complete() && bound
        })
    };
    let sibling = kinds
        .iter()
        .find_map(|kind| ValueFlowPlan::authored_dispatch_target(kind));
    let mut closures = Vec::new();
    for kind in kinds {
        let target = if matches!(kind, DispatchBoundaryKind::Unresolved) {
            sibling
        } else {
            ValueFlowPlan::authored_dispatch_target(kind)
        };
        if let Some(closure) = target.and_then(|target| {
            authored_summary_closure(
                call,
                &context,
                target,
                summaries,
                resolved_external,
                bindable,
            )
        }) && !closures.contains(&closure)
        {
            closures.push(closure);
        }
    }
    closures
}

fn validate_mount(
    procedure: &ProcedureHandle,
    mount: crate::analyzer::semantic::WorkspaceMountId,
) -> Result<(), ValueFlowPlanError> {
    if procedure.artifact().key().mount() == mount {
        Ok(())
    } else {
        Err(ValueFlowPlanError::ForeignWorkspace)
    }
}

fn validate_event(
    point: &ProgramPointHandle,
    carrier: &ValueFlowCarrier,
    mount: crate::analyzer::semantic::WorkspaceMountId,
) -> Result<(), ValueFlowPlanError> {
    validate_mount(point.procedure(), mount)?;
    if carrier
        .procedure()
        .is_some_and(|procedure| procedure != point.procedure())
    {
        return Err(ValueFlowPlanError::InvalidEventCarrier);
    }
    Ok(())
}

/// One dense carrier per stable key, plus the reverse map from every handle
/// that named it.
struct CarrierIndex {
    carriers: Vec<ValueFlowCarrier>,
    carrier_keys: Vec<ValueFlowCarrierKey>,
    carrier_ids: HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
}

/// Give every named carrier one dense ID, keyed by its stable identity.
///
/// The stable key is the plan's carrier identity: `carrier_keys` is the sorted
/// domain `carrier_id_for_key` searches, and it is what
/// `propagation_semantics_digest` encodes. Handle equality is finer than that,
/// because a `ProcedureHandle` compares its owning `Arc<SemanticArtifact>` by
/// pointer. A caller that walks an interprocedural closure can therefore
/// present one procedure twice: the byte-bounded artifact cache may evict an
/// artifact that a later call resolution re-materializes, and both handles then
/// reach the plan. Those candidates name one entity, so they share one dense
/// ID, and `carrier_ids` retains every handle that named it so a client holding
/// either materialization still resolves it.
///
/// Two candidates that share a key but do not name one entity are a real
/// identity failure: `stable_key` lost a distinction the plan cannot recover,
/// and merging them would silently join two entities' flows. The plan refuses
/// that input instead.
fn assign_carrier_ids(
    candidates: Vec<ValueFlowCarrier>,
    max_carriers: usize,
) -> Result<CarrierIndex, ValueFlowPlanError> {
    let mut keyed = candidates
        .into_iter()
        .map(|carrier| Ok((carrier.stable_key()?, carrier)))
        .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;
    keyed.sort_by(|left, right| left.0.cmp(&right.0));

    let mut groups = Vec::new();
    let mut start = 0usize;
    while start < keyed.len() {
        let end = start + keyed[start..].partition_point(|entry| entry.0 == keyed[start].0);
        groups.push((start, end));
        start = end;
    }
    if groups.len() > max_carriers {
        return Err(ValueFlowPlanError::LimitExceeded);
    }

    let mut index = CarrierIndex {
        carriers: Vec::with_capacity(groups.len()),
        carrier_keys: Vec::with_capacity(groups.len()),
        carrier_ids: HashMap::default(),
    };
    for (ordinal, (start, end)) in groups.into_iter().enumerate() {
        let (key, representative) = &keyed[start];
        if keyed[start + 1..end]
            .iter()
            .any(|(_, carrier)| !carrier.denotes_same_entity(representative))
        {
            // Equal keys can still denote different entities through outer cardinality,
            // port variant (ProcedurePort versus CaptureSlot), or artifact-scoped
            // ordinary roots. #7933 tracks which become key discriminants and which
            // remain deliberate refusals.
            return Err(ValueFlowPlanError::StableCarrierCollision);
        }
        let id = ValueFlowCarrierId::try_from_index(ordinal)
            .map_err(|_| ValueFlowPlanError::CarrierIdOverflow)?;
        for (_, carrier) in &keyed[start..end] {
            index.carrier_ids.insert(carrier.clone(), id);
        }
        index.carrier_keys.push(key.clone());
        index.carriers.push(representative.clone());
    }
    Ok(index)
}

fn lookup_carrier(
    ids: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
    endpoint: &crate::analyzer::semantic::ValueFlowEndpoint,
) -> Result<ValueFlowCarrierId, ValueFlowPlanError> {
    ids.get(&ValueFlowCarrier::from(endpoint))
        .copied()
        .ok_or(ValueFlowPlanError::MissingCarrier)
}

fn append_snapshot_relation_carriers(
    snapshot: &ValueFlowSnapshot,
    output: &mut Vec<ValueFlowCarrier>,
    admission: &mut PlanRelationAdmission,
) -> Result<(), ValueFlowPlanError> {
    admission.admit(snapshot.relations().len())?;
    for relation in snapshot.relations() {
        output.push(ValueFlowCarrier::from(&relation.source));
        output.push(ValueFlowCarrier::from(&relation.target));
        admission.appended_relation_carriers(2);
    }
    Ok(())
}

fn append_pending_call_carriers(
    rules: &[PendingCallFlowRule],
    output: &mut Vec<ValueFlowCarrier>,
    admission: &mut PlanRelationAdmission,
) {
    for rule in rules {
        output.push(rule.source.clone());
        output.push(rule.target.clone());
        admission.appended_relation_carriers(2);
    }
}

fn append_binding_carriers(
    binding: &CallBinding,
    output: &mut Vec<ValueFlowCarrier>,
    admission: &mut PlanRelationAdmission,
) -> Result<(), ValueFlowPlanError> {
    admission.admit(call_binding_rule_count(binding))?;
    let before = output.len();
    match binding {
        CallBinding::Receiver { actual, formal, .. } => {
            output.push(ValueFlowCarrier::for_value(actual.clone()));
            output.push(ValueFlowCarrier::Port(formal.clone()));
        }
        CallBinding::ArgumentGroup(group) => {
            for mapping in group.mappings() {
                output.push(argument_carrier(mapping.value().actual())?);
                output.push(ValueFlowCarrier::Port(mapping.value().formal().clone()));
            }
        }
        CallBinding::ImplicitArgument { source, formal, .. } => {
            output.push(ValueFlowCarrier::for_value(source.clone()));
            output.push(ValueFlowCarrier::Port(formal.clone()));
        }
        CallBinding::NormalReturn { formal, result, .. }
        | CallBinding::ExceptionalReturn { formal, result, .. } => {
            output.push(ValueFlowCarrier::Port(formal.clone()));
            output.push(ValueFlowCarrier::for_value(result.clone()));
        }
    }
    admission.appended_relation_carriers(output.len() - before);
    Ok(())
}

fn call_binding_rule_count(binding: &CallBinding) -> usize {
    match binding {
        CallBinding::ArgumentGroup(group) => group.mappings().len(),
        _ => 1,
    }
}

pub(super) fn call_location_oracle_limits(max_access_path: usize) -> OracleLimits {
    let mut values = OracleLimits::default().values();
    values.access_path_length = max_access_path;
    OracleLimits::new(values).expect("validated value-flow access-path limit is positive")
}

fn snapshot_for_procedure<'a>(
    snapshots: &'a [ValueFlowInput<ValueFlowSnapshot>],
    procedure: &ProcedureHandle,
) -> Option<&'a ValueFlowSnapshot> {
    snapshots
        .iter()
        .find(|input| input.value().procedure().durable_key() == procedure.durable_key())
        .map(ValueFlowInput::value)
}

fn binding_coverage_quality(bindings: &CallBindings) -> (ProofStatus, EvidenceCompleteness) {
    if bindings.coverage() == CandidateCoverage::Exhaustive && !bindings.context().was_truncated() {
        (ProofStatus::Proven, EvidenceCompleteness::Complete)
    } else {
        (
            ProofStatus::Unproven("call binding coverage is incomplete".into()),
            EvidenceCompleteness::Partial("call binding coverage is incomplete".into()),
        )
    }
}

/// Formal member evidence and any canonical identities introduced by an
/// admitted endpoint demand. Native locations have no retained component keys.
#[derive(Clone)]
struct FormalLocationCarrier {
    origin: CallerOrigin,
    retained_component_fields: Vec<AccessSelector>,
}

fn formal_location_carriers(
    snapshot: &ValueFlowSnapshot,
    formal: &crate::analyzer::semantic::ProcedurePortHandle,
    demanded: &[ValueFlowCarrier],
) -> Vec<FormalLocationCarrier> {
    let mut locations = Vec::<FormalLocationCarrier>::new();
    for relation in snapshot.relations() {
        for endpoint in [&relation.source, &relation.target] {
            let ValueFlowEndpoint::Location(location) = endpoint else {
                continue;
            };
            if !matches!(
                location.path().root(),
                AccessPathRoot::ProcedurePort(port) if port == formal
            ) {
                continue;
            }
            if let Some(existing) = locations
                .iter_mut()
                .find(|existing| existing.origin.location == **location)
            {
                existing.origin.proof =
                    merge_call_rule_proof(&existing.origin.proof, relation.proof.clone());
                existing.origin.completeness = merge_call_rule_completeness(
                    &existing.origin.completeness,
                    relation.completeness.clone(),
                );
            } else {
                locations.push(FormalLocationCarrier {
                    origin: CallerOrigin {
                        location: (**location).clone(),
                        proof: relation.proof.clone(),
                        completeness: relation.completeness.clone(),
                    },
                    retained_component_fields: Vec::new(),
                });
            }
        }
    }
    for carrier in demanded {
        let ValueFlowCarrier::Location(location) = carrier else {
            continue;
        };
        if !matches!(location.path().root(), AccessPathRoot::ProcedurePort(port) if port == formal)
        {
            continue;
        }
        let index = locations
            .iter()
            .position(|existing| existing.origin.location == **location)
            .unwrap_or_else(|| {
                let index = locations.len();
                locations.push(FormalLocationCarrier {
                    origin: CallerOrigin {
                        location: (**location).clone(),
                        proof: ProofStatus::Proven,
                        completeness: EvidenceCompleteness::Complete,
                    },
                    retained_component_fields: Vec::new(),
                });
                index
            });
        // These are identity keys, not accessor declaration chains. Preserve
        // only identities supplied by the new model-aware demand closure;
        // the ordinary call path keeps its existing spelling rules.
        locations[index].retained_component_fields = location
            .path()
            .selectors()
            .iter()
            .filter(|selector| {
                matches!(selector, AccessSelector::Field(field)
                if field.locator().is_artifact_independent_field())
            })
            .cloned()
            .collect();
    }
    locations
}

fn port_location(
    port: &crate::analyzer::semantic::ProcedurePortHandle,
    limits: OracleLimits,
) -> Result<AbstractLocation, ValueFlowPlanError> {
    let root = match port.kind() {
        ProcedurePortKind::Capture { .. } => AccessPathRoot::CaptureSlot(port.clone()),
        ProcedurePortKind::Receiver
        | ProcedurePortKind::Parameter { .. }
        | ProcedurePortKind::NormalReturn
        | ProcedurePortKind::IndexedNormalReturn { .. }
        | ProcedurePortKind::ExceptionalReturn => AccessPathRoot::ProcedurePort(port.clone()),
    };
    let object = AbstractObject::new(root.clone(), ObjectCardinality::Unknown)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    let path = AccessPath::exact(root, Vec::new(), limits)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    AbstractLocation::new(object, path).map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)
}

pub(crate) fn value_location(
    value: &crate::analyzer::semantic::ValueHandle,
    limits: OracleLimits,
) -> Result<AbstractLocation, ValueFlowPlanError> {
    let root = AccessPathRoot::Value(value.clone());
    let object = AbstractObject::new(root.clone(), ObjectCardinality::Unknown)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    let path = AccessPath::exact(root, Vec::new(), limits)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    AbstractLocation::new(object, path).map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)
}

fn relation_has_identity_barrier(relation: &crate::analyzer::semantic::ValueFlowRelation) -> bool {
    relation_transfer(relation).is_some()
}

/// Whether this relation stops the source's member *contents* from reaching the
/// other side.
///
/// A duplicating transfer separates storage while starting the destination out
/// holding what the source held, so a member read on the destination still
/// observes the source's member. Only a transfer that restructures or changes
/// the value stops that.
fn relation_discards_copied_contents(
    relation: &crate::analyzer::semantic::ValueFlowRelation,
) -> bool {
    relation_transfer(relation)
        .is_some_and(|transfer| !transfer.is_some_and(ValueTransfer::preserves_member_contents))
}

/// The transfer this relation crosses, when it crosses one.
///
/// The outer `Option` is whether a transfer applies at all; the inner one is
/// whether its exact payload is retained on the relation.
fn relation_transfer(
    relation: &crate::analyzer::semantic::ValueFlowRelation,
) -> Option<Option<ValueTransfer>> {
    if let Some(transfer) = relation.transfer {
        return Some(Some(transfer));
    }
    let Some(point) = relation
        .point
        .procedure()
        .semantics()
        .point(relation.point.id())
    else {
        debug_assert!(false, "validated value-flow relation names a live point");
        return Some(None);
    };
    match point
        .events
        .get(relation.event_index as usize)
        .map(|event| &event.effect)
    {
        Some(SemanticEffect::ValueFlow {
            kind: ValueFlowKind::Transfer(transfer),
            ..
        }) => Some(Some(*transfer)),
        // An exact transfer is one definition written as two adjacent events,
        // and the oracle publishes a relation for each. Reading the assignment
        // alone would let a walk cross the very barrier its paired transfer
        // states, so the pair is resolved here exactly as the IR contract
        // spells it.
        Some(SemanticEffect::Assignment { target, value }) => point
            .events
            .get(relation.event_index as usize + 1)
            .and_then(|event| match event.effect {
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Transfer(transfer),
                    source,
                    target: flow_target,
                } if source == *value && flow_target == *target => Some(Some(transfer)),
                _ => None,
            }),
        _ => None,
    }
}

fn append_origin(
    search: &mut CallerOriginSearch,
    location: AbstractLocation,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    max_origins: usize,
) {
    if let Some(existing) = search
        .origins
        .iter_mut()
        .find(|existing| existing.location == location)
    {
        existing.proof = merge_call_rule_proof(&existing.proof, proof);
        existing.completeness = merge_call_rule_completeness(&existing.completeness, completeness);
        return;
    }
    if search.origins.len() >= max_origins {
        search.incomplete = true;
        return;
    }
    search.origins.push(CallerOrigin {
        location,
        proof,
        completeness,
    });
}

/// The caller locations whose *storage* the formal shares.
///
/// Any transfer stops this walk: an identity-separating copy means a callee
/// write can never be observed through the caller's own storage.
pub(super) fn caller_storage_origins<'snapshot>(
    actual: &CallArgumentEndpoint,
    snapshot: Option<&'snapshot ValueFlowSnapshot>,
    max_origins: usize,
    path_limits: OracleLimits,
    indexes: &mut CallerOriginIndexes<'snapshot>,
) -> CallerOriginSearch {
    caller_origin_paths(
        actual,
        snapshot,
        max_origins,
        path_limits,
        indexes,
        relation_has_identity_barrier,
    )
}

/// The caller locations whose *contents* the formal starts out holding.
///
/// A duplicating transfer is crossed here: passing an aggregate by value gives
/// the callee its own storage holding the caller's members, so a member read in
/// the callee observes the caller's member even though a write does not travel
/// back.
fn caller_content_origins<'snapshot>(
    actual: &CallArgumentEndpoint,
    snapshot: Option<&'snapshot ValueFlowSnapshot>,
    max_origins: usize,
    path_limits: OracleLimits,
    indexes: &mut CallerOriginIndexes<'snapshot>,
) -> CallerOriginSearch {
    caller_origin_paths(
        actual,
        snapshot,
        max_origins,
        path_limits,
        indexes,
        relation_discards_copied_contents,
    )
}

/// One caller location whose contents a formal bound to an actual starts out
/// holding. `proven_complete` is whether the walk that found it crossed only
/// proven and complete relations.
#[derive(Debug, Clone)]
pub struct CallerContentLocation {
    pub location: AbstractLocation,
    pub proven_complete: bool,
}

/// The caller locations whose contents a formal bound to the value `actual`
/// starts out holding, found by the walk the call-location rules of this plan
/// use (`caller_content_origins`). `complete` is false when the walk could not
/// account for every backing location of the actual.
#[derive(Debug, Clone)]
pub struct CallerContentLocations {
    pub locations: Vec<CallerContentLocation>,
    pub complete: bool,
    /// Materialized descendants in this same snapshot; no recursive expansion
    /// of aggregates stored inside a component is performed.
    pub components: Vec<CallerContentLocation>,
    /// All encountered native components were proven and retained. Empty
    /// observations still need independent membership proof from a complete
    /// modeled producer; they do not establish an empty aggregate.
    pub components_complete: bool,
}

/// The caller locations backing the contents of `actual`, in the caller's
/// own `snapshot`. The composition engine roots a callee's heap input port at
/// these locations, as the plan's call-location rules do.
pub fn caller_content_locations(
    actual: &crate::analyzer::semantic::ValueHandle,
    snapshot: &ValueFlowSnapshot,
    limits: ValueFlowPlanLimits,
) -> CallerContentLocations {
    assert!(
        actual.procedure() == snapshot.procedure(),
        "a caller's content origins are read from the caller's own snapshot"
    );
    let search = caller_content_origins(
        &CallArgumentEndpoint::Value(actual.clone()),
        Some(snapshot),
        limits.max_carriers,
        call_location_oracle_limits(limits.max_access_path),
        &mut CallerOriginIndexes::default(),
    );
    let locations = search
        .origins
        .into_iter()
        .map(|origin| CallerContentLocation {
            proven_complete: origin.proof == ProofStatus::Proven
                && origin.completeness == EvidenceCompleteness::Complete,
            location: origin.location,
        })
        .collect::<Vec<_>>();
    let mut components = Vec::<CallerContentLocation>::new();
    let mut component_ids = HashMap::<&AbstractLocation, usize>::default();
    // Normalize prefixes once, using the same vocabulary and exact-prefix
    // semantics as exact_location_covers_read. Avoid scanning every origin
    // and every previously observed member for each snapshot endpoint.
    let mut origin_prefixes: HashMap<
        &AccessPathRoot,
        HashSet<Box<[crate::analyzer::semantic::partial_flow::ports::HeapSelector]>>,
    > = HashMap::default();
    for origin in locations
        .iter()
        .filter(|origin| origin.proven_complete && origin.location.path().is_exact())
    {
        origin_prefixes
            .entry(origin.location.path().root())
            .or_default()
            .insert(crate::analyzer::semantic::partial_flow::heap_selectors(
                origin.location.path().selectors(),
            ));
    }
    let mut components_complete = !search.incomplete
        && !snapshot.relations_may_be_missing()
        && !locations.is_empty()
        && locations
            .iter()
            .all(|origin| origin.proven_complete && origin.location.path().is_exact());
    // Flat existing endpoints only; no recursive expansion of stored objects.
    for relation in snapshot.relations() {
        for endpoint in [&relation.source, &relation.target] {
            let ValueFlowEndpoint::Location(location) = endpoint else {
                continue;
            };
            let Some(prefixes) = origin_prefixes.get(location.path().root()) else {
                continue;
            };
            let selectors = crate::analyzer::semantic::partial_flow::heap_selectors(
                location.path().selectors(),
            );
            if !(0..selectors.len()).any(|length| prefixes.contains(&selectors[..length])) {
                continue;
            }
            let proven_complete = relation.proof == ProofStatus::Proven
                && relation.completeness == EvidenceCompleteness::Complete
                && location.path().is_exact();
            components_complete &= proven_complete;
            if let Some(index) = component_ids.get(location.as_ref()) {
                components[*index].proven_complete &= proven_complete;
            } else if components.len().saturating_add(locations.len()) < limits.max_carriers {
                component_ids.insert(location.as_ref(), components.len());
                components.push(CallerContentLocation {
                    location: (**location).clone(),
                    proven_complete,
                });
            } else {
                components_complete = false;
            }
        }
    }
    CallerContentLocations {
        locations,
        complete: !search.incomplete && !snapshot.relations_may_be_missing(),
        components,
        components_complete,
    }
}

// One temporary index per exact snapshot, shared by gap checks and call
// projection. Full handles preserve materialization identity; bare ValueIds
// would conflate different files or two materializations of the same file.
#[derive(Default)]
pub(super) struct CallerOriginIndexes<'snapshot> {
    entries: Vec<CallerOriginIndex<'snapshot>>,
}

struct CallerOriginIndex<'snapshot> {
    snapshot: &'snapshot ValueFlowSnapshot,
    incoming: HashMap<
        &'snapshot crate::analyzer::semantic::ValueHandle,
        Vec<&'snapshot crate::analyzer::semantic::ValueFlowRelation>,
    >,
    member_owners: HashSet<&'snapshot crate::analyzer::semantic::ValueHandle>,
    addressed_places: HashMap<crate::analyzer::semantic::ValueId, Vec<Option<AccessPathRoot>>>,
}

impl<'snapshot> CallerOriginIndexes<'snapshot> {
    fn for_snapshot(
        &mut self,
        snapshot: &'snapshot ValueFlowSnapshot,
    ) -> &CallerOriginIndex<'snapshot> {
        let index = if let Some(index) = self
            .entries
            .iter()
            .position(|entry| std::ptr::eq(entry.snapshot, snapshot))
        {
            index
        } else {
            let mut incoming = HashMap::<_, Vec<_>>::default();
            let mut member_owners = HashSet::default();
            let mut borrowed_addresses = HashSet::default();
            for relation in snapshot.relations() {
                if let ValueFlowEndpoint::Value(target) = &relation.target {
                    incoming.entry(target).or_default().push(relation);
                    let point = snapshot
                        .procedure()
                        .semantics()
                        .point(relation.point.id())
                        .expect("validated relation point");
                    if matches!(
                        point.events[relation.event_index as usize].effect,
                        SemanticEffect::ValueFlow {
                            kind: ValueFlowKind::AddressOf,
                            ..
                        }
                    ) {
                        borrowed_addresses.insert(target.id());
                    }
                }
                if relation.kind == ValueFlowRelationKind::MemoryStore
                    && let ValueFlowEndpoint::Location(location) = &relation.target
                    && !location.path().selectors().is_empty()
                    && let AccessPathRoot::Value(owner) = location.path().root()
                {
                    member_owners.insert(owner);
                }
            }
            let mut addressed_places = HashMap::<_, Vec<_>>::default();
            for alias in snapshot.procedure().semantics().pointer_aliases() {
                // Ordinary borrows keep their existing incoming value/object
                // flow. Their new aliases name storage for pointer queries,
                // rather than replacing a caller's object with its binding.
                if !borrowed_addresses.contains(&alias.pointer)
                    && snapshot
                        .procedure()
                        .semantics()
                        .value(alias.pointer)
                        .is_some_and(|value| value.kind == SemanticValueKind::Address)
                {
                    addressed_places.entry(alias.pointer).or_default().push(
                        crate::analyzer::semantic::workspace_oracle::heap::exact_addressed_pointer_root(snapshot.procedure(), alias));
                }
            }
            self.entries.push(CallerOriginIndex {
                snapshot,
                incoming,
                member_owners,
                addressed_places,
            });
            self.entries.len() - 1
        };
        &self.entries[index]
    }
}

fn caller_origin_paths<'snapshot>(
    actual: &CallArgumentEndpoint,
    snapshot: Option<&'snapshot ValueFlowSnapshot>,
    max_origins: usize,
    path_limits: OracleLimits,
    indexes: &mut CallerOriginIndexes<'snapshot>,
    stops_walk: fn(&crate::analyzer::semantic::ValueFlowRelation) -> bool,
) -> CallerOriginSearch {
    if let CallArgumentEndpoint::Location { location, .. } = actual {
        let mut search = CallerOriginSearch::default();
        let mut completeness = EvidenceCompleteness::Complete;
        if !location.path().is_exact() {
            completeness = EvidenceCompleteness::Partial(
                "caller argument location retains an unresolved access path".into(),
            );
        }
        let Ok(ValueFlowCarrier::Location(location)) = argument_carrier(actual) else {
            search.incomplete = true;
            return search;
        };
        append_origin(
            &mut search,
            *location,
            ProofStatus::Proven,
            completeness,
            max_origins,
        );
        return search;
    }

    let Some(snapshot) = snapshot else {
        return CallerOriginSearch {
            incomplete: true,
            ..CallerOriginSearch::default()
        };
    };
    let CallArgumentEndpoint::Value(actual) = actual else {
        unreachable!("location call argument endpoint returned above")
    };
    let index = indexes.for_snapshot(snapshot);
    let incoming = &index.incoming;
    let member_owners = &index.member_owners;

    #[derive(Debug, Clone)]
    struct PendingOrigin {
        value: crate::analyzer::semantic::ValueHandle,
        proof: ProofStatus,
        completeness: EvidenceCompleteness,
        depth: usize,
    }
    let mut pending = vec![PendingOrigin {
        value: actual.clone(),
        proof: ProofStatus::Proven,
        completeness: EvidenceCompleteness::Complete,
        depth: 0,
    }];
    let mut expanded = HashMap::<_, u8>::default();
    let mut search = CallerOriginSearch::default();
    while let Some(current) = pending.pop() {
        // Expand once initially and again for each newly observed deficit.
        // Independent alias paths must not erase weaker evidence at a join.
        let classes = 1
            | (u8::from(current.proof != ProofStatus::Proven) << 1)
            | (u8::from(current.completeness != EvidenceCompleteness::Complete) << 2);
        let seen = expanded.entry(current.value.clone()).or_default();
        if classes & !*seen == 0 {
            continue;
        }
        *seen |= classes;
        if current.depth >= path_limits.access_path_length() {
            search.incomplete = true;
            continue;
        }
        if current.value.procedure() != snapshot.procedure() {
            search.incomplete = true;
            continue;
        }
        // Taking an address does not load the value of the place. A pointer
        // receiver shares that place's storage, including fields written by
        // its body; rooting it at the Address temporary loses those writes.
        if let Some(places) = index.addressed_places.get(&current.value.id()) {
            for root in places {
                let Some(root) = root else {
                    search.incomplete = true;
                    continue;
                };
                let location = AbstractObject::new(root.clone(), ObjectCardinality::Unknown)
                    .and_then(|object| {
                        AccessPath::exact(root.clone(), Vec::new(), path_limits)
                            .and_then(|path| AbstractLocation::new(object, path))
                    });
                match location {
                    Ok(location) => append_origin(
                        &mut search,
                        location,
                        current.proof.clone(),
                        current.completeness.clone(),
                        max_origins,
                    ),
                    Err(_) => search.incomplete = true,
                }
            }
            continue;
        }
        // Explicit destination members are the caller's current snapshot.
        // Walking back across a copy would instead read the source at call
        // time, after intervening writes may have changed it.
        if member_owners.contains(&current.value) {
            match value_location(&current.value, path_limits) {
                Ok(location) => append_origin(
                    &mut search,
                    location,
                    current.proof,
                    current.completeness,
                    max_origins,
                ),
                Err(_) => search.incomplete = true,
            }
            continue;
        }
        let Some(relations) = incoming.get(&current.value) else {
            // A value no relation defines is its own storage root, the same
            // canonicalization the oracle applies to a value with no load
            // origin.
            match value_location(&current.value, path_limits) {
                Ok(location) => append_origin(
                    &mut search,
                    location,
                    current.proof.clone(),
                    current.completeness.clone(),
                    max_origins,
                ),
                Err(_) => search.incomplete = true,
            }
            continue;
        };
        for relation in relations {
            let proof = merge_call_rule_proof(&current.proof, relation.proof.clone());
            let completeness =
                merge_call_rule_completeness(&current.completeness, relation.completeness.clone());
            if stops_walk(relation) {
                // A transfer may carry ordinary value dependence but never
                // proves that the caller and callee observe one backing store.
                // A missing transfer payload cannot prove that the member
                // contents were discarded either; retain the open obligation.
                if relation_transfer(relation) == Some(None) {
                    search.incomplete = true;
                }
                continue;
            }
            match (&relation.source, relation.kind) {
                (ValueFlowEndpoint::Location(location), ValueFlowRelationKind::MemoryLoad)
                | (ValueFlowEndpoint::Location(location), ValueFlowRelationKind::Assignment)
                | (ValueFlowEndpoint::Location(location), ValueFlowRelationKind::Allocation) => {
                    let location = if relation.kind == ValueFlowRelationKind::Allocation {
                        match value_location(&current.value, path_limits) {
                            Ok(location) => location,
                            Err(_) => {
                                search.incomplete = true;
                                continue;
                            }
                        }
                    } else {
                        (**location).clone()
                    };
                    append_origin(&mut search, location, proof, completeness, max_origins);
                }
                (ValueFlowEndpoint::Port(port), ValueFlowRelationKind::Parameter)
                | (ValueFlowEndpoint::Port(port), ValueFlowRelationKind::Receiver) => {
                    match port_location(port, path_limits) {
                        Ok(location) => {
                            append_origin(&mut search, location, proof, completeness, max_origins)
                        }
                        Err(_) => search.incomplete = true,
                    }
                }
                (ValueFlowEndpoint::Value(source), ValueFlowRelationKind::Assignment) => {
                    pending.push(PendingOrigin {
                        value: source.clone(),
                        proof,
                        completeness,
                        depth: current.depth.saturating_add(1),
                    });
                }
                _ => {}
            }
        }
    }
    search
}

struct ProjectedLocationRuleInputs<'input, 'snapshot> {
    bindings: &'input CallBindings,
    actual: &'input CallArgumentEndpoint,
    mapping_proof: ProofStatus,
    mapping_completeness: EvidenceCompleteness,
    kind: CallFlowRuleKind,
    callee_locations: &'input [FormalLocationCarrier],
    caller_snapshot: Option<&'snapshot ValueFlowSnapshot>,
    max_origins: usize,
    path_limits: OracleLimits,
}

fn append_projected_location_rules<'snapshot>(
    inputs: ProjectedLocationRuleInputs<'_, 'snapshot>,
    caller_origins: &mut CallerOriginIndexes<'snapshot>,
    output: &mut impl CallLocationRuleSink,
) -> Result<bool, ValueFlowPlanError> {
    let ProjectedLocationRuleInputs {
        bindings,
        actual,
        mapping_proof,
        mapping_completeness,
        kind,
        callee_locations,
        caller_snapshot,
        max_origins,
        path_limits,
    } = inputs;
    // Scalar-only formals have no location projection to consume an origin.
    if callee_locations.is_empty() {
        return Ok(true);
    }
    let origins = match kind {
        // Reading the formal's member at entry observes the caller's member,
        // whether the actual was aliased or duplicated by value.
        CallFlowRuleKind::Call => caller_content_origins(
            actual,
            caller_snapshot,
            max_origins,
            path_limits,
            caller_origins,
        ),
        // Observing a callee write in the caller requires shared storage.
        CallFlowRuleKind::NormalReturn | CallFlowRuleKind::ExceptionalReturn => {
            caller_storage_origins(
                actual,
                caller_snapshot,
                max_origins,
                path_limits,
                caller_origins,
            )
        }
    };
    if origins.origins.is_empty() {
        return Ok(!origins.incomplete);
    }
    let mut complete = !origins.incomplete;
    let multiple_origins = origins.incomplete || origins.origins.len() > 1;
    // The binding can name a call temporary. Its direct assignment source is
    // the argument as written; walking farther can cross into another value's
    // storage, whose member spelling says nothing about this argument's copy.
    // A paired Assignment/Transfer is a copy edge, not a plain assignment.
    let actual_root = match actual {
        CallArgumentEndpoint::Location { location, .. } => Some(location.path().root().clone()),
        CallArgumentEndpoint::Value(value) => {
            let mut roots = caller_snapshot
                .and_then(|snapshot| caller_origins.for_snapshot(snapshot).incoming.get(value))
                .into_iter()
                .flatten()
                .filter(|relation| {
                    relation.kind == ValueFlowRelationKind::Assignment
                        && relation_transfer(relation).is_none()
                })
                .filter_map(|relation| match &relation.source {
                    ValueFlowEndpoint::Value(source) => Some(AccessPathRoot::Value(source.clone())),
                    ValueFlowEndpoint::Location(source) => Some(source.path().root().clone()),
                    _ => None,
                });
            let first = roots
                .next()
                .unwrap_or_else(|| AccessPathRoot::Value(value.clone()));
            roots.all(|root| root == first).then_some(first)
        }
    };
    for origin in origins.origins {
        for formal_location in callee_locations {
            let (location, truncated) = match substitute_call_location(
                &origin.location,
                &formal_location.origin.location,
                bindings.call().procedure(),
                caller_snapshot,
                path_limits,
                actual_root.as_ref(),
                &formal_location.retained_component_fields,
            ) {
                Ok(location) => location,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            let mut proof = bindings.candidate().proof().clone();
            proof = merge_call_rule_proof(&proof, mapping_proof.clone());
            proof = merge_call_rule_proof(&proof, origin.proof.clone());
            proof = merge_call_rule_proof(&proof, formal_location.origin.proof.clone());
            let mut completeness = bindings.candidate().completeness().clone();
            completeness =
                merge_call_rule_completeness(&completeness, mapping_completeness.clone());
            completeness = merge_call_rule_completeness(&completeness, origin.completeness.clone());
            completeness = merge_call_rule_completeness(
                &completeness,
                formal_location.origin.completeness.clone(),
            );
            if multiple_origins {
                completeness = merge_call_rule_completeness(
                    &completeness,
                    EvidenceCompleteness::Partial(
                        "caller actual has multiple or incomplete backing origins".into(),
                    ),
                );
            }
            if truncated {
                completeness = merge_call_rule_completeness(
                    &completeness,
                    EvidenceCompleteness::Partial("call-location access path was bounded".into()),
                );
            }
            output.push(CallLocationRule {
                bindings,
                kind,
                // The caller side of both directions is the same projected
                // location: the actual's own storage with the formal's
                // selectors appended. Using the bare origin in the call
                // direction asked whether the whole container is tainted rather
                // than the member the callee reads, so no member rule fired.
                source: if kind == CallFlowRuleKind::Call {
                    &location
                } else {
                    &formal_location.origin.location
                },
                target: if kind == CallFlowRuleKind::Call {
                    &formal_location.origin.location
                } else {
                    &location
                },
                proof,
                completeness,
            })?;
        }
    }
    Ok(complete)
}

#[allow(clippy::too_many_arguments)]
fn append_projected_call_location_rules<'snapshot>(
    bindings: &CallBindings,
    snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
    call_storage_indexes: &HashMap<ProcedureHandle, CallStorageRelationIndex>,
    limits: ValueFlowPlanLimits,
    caller_origins: &mut CallerOriginIndexes<'snapshot>,
    output: &mut impl CallLocationRuleSink,
    demanded: &[ValueFlowCarrier],
) -> Result<bool, ValueFlowPlanError> {
    let caller_snapshot = snapshot_for_procedure(snapshots, bindings.call().procedure());
    let callee_snapshot = snapshot_for_procedure(snapshots, bindings.callee());
    let Some(callee_snapshot) = callee_snapshot else {
        return Ok(true);
    };
    let max_origins = limits.max_carriers;
    let path_limits = call_location_oracle_limits(limits.max_access_path);
    let (coverage_proof, coverage_completeness) = binding_coverage_quality(bindings);
    let mut complete = true;
    for binding in bindings.bindings() {
        match binding {
            CallBinding::Receiver { actual, formal, .. } => {
                let actual = CallArgumentEndpoint::Value(actual.clone());
                let formal_locations = formal_location_carriers(callee_snapshot, formal, demanded);
                if matches!(
                    bindings.candidate().member_receiver_preparation(),
                    Some(
                        crate::analyzer::semantic::MemberReceiverPreparation::CopyValue
                            | crate::analyzer::semantic::MemberReceiverPreparation::CopyPointee
                    )
                ) {
                    // Per-file unknown selection cannot snapshot these fields.
                    // Preserve the copy barrier and open coverage until the
                    // selected receiver's copied contents are represented.
                    complete &= formal_locations.is_empty();
                    continue;
                }
                complete &= append_projected_location_rules(
                    ProjectedLocationRuleInputs {
                        bindings,
                        actual: &actual,
                        mapping_proof: coverage_proof.clone(),
                        mapping_completeness: coverage_completeness.clone(),
                        kind: CallFlowRuleKind::Call,
                        callee_locations: &formal_locations,
                        caller_snapshot,
                        max_origins,
                        path_limits,
                    },
                    caller_origins,
                    output,
                )?;
                complete &= append_projected_location_rules(
                    ProjectedLocationRuleInputs {
                        bindings,
                        actual: &actual,
                        mapping_proof: coverage_proof.clone(),
                        mapping_completeness: coverage_completeness.clone(),
                        kind: CallFlowRuleKind::NormalReturn,
                        callee_locations: &formal_locations,
                        caller_snapshot,
                        max_origins,
                        path_limits,
                    },
                    caller_origins,
                    output,
                )?;
            }
            CallBinding::ArgumentGroup(group) => {
                for mapping in group.mappings() {
                    let mapping_value = mapping.value();
                    let actual = mapping_value.actual();
                    let formal_locations =
                        formal_location_carriers(callee_snapshot, mapping_value.formal(), demanded);
                    let mapping_completeness = merge_call_rule_completeness(
                        &coverage_completeness,
                        mapping.completeness().clone(),
                    );
                    let mapping_proof =
                        merge_call_rule_proof(&coverage_proof, mapping.proof().clone());
                    // A by-value copy carries its members into the formal, but
                    // does not make later callee writes visible in the actual.
                    // Unknown conversion typing cannot discharge a demanded
                    // member read even when the origin search finds nothing.
                    let preserves_contents = match mapping_value.conversion() {
                        None | Some(Ok(None)) => true,
                        Some(Ok(Some(transfer))) => transfer.preserves_member_contents(),
                        Some(Err(_)) => {
                            complete &= formal_locations.is_empty();
                            false
                        }
                    };
                    if preserves_contents {
                        complete &= append_projected_location_rules(
                            ProjectedLocationRuleInputs {
                                bindings,
                                actual,
                                mapping_proof: mapping_proof.clone(),
                                mapping_completeness: mapping_completeness.clone(),
                                kind: CallFlowRuleKind::Call,
                                callee_locations: &formal_locations,
                                caller_snapshot,
                                max_origins,
                                path_limits,
                            },
                            caller_origins,
                            output,
                        )?;
                    }
                    if !formal_locations.is_empty() {
                        // Passing mode alone cannot distinguish a copied
                        // object from a reference carried as a value.
                        let formal_port = match mapping_value.formal().kind() {
                            ProcedurePortKind::Receiver => {
                                crate::analyzer::semantic::partial_flow::PartialFlowPort::Receiver
                            }
                            ProcedurePortKind::Parameter { ordinal } => {
                                crate::analyzer::semantic::partial_flow::PartialFlowPort::Parameter {
                                    ordinal,
                                }
                            }
                            _ => unreachable!("an argument mapping names an input formal"),
                        };
                        let direct_fields =
                            direct_formal_store_fields(bindings.callee(), &formal_port);
                        let mut writeback_locations = Vec::new();
                        for formal_location in &formal_locations {
                            let path = formal_location.origin.location.path();
                            let member = if path.is_exact()
                                && matches!(path.root(), AccessPathRoot::ProcedurePort(port) if port == mapping_value.formal())
                                && matches!(path.selectors(), [AccessSelector::Field(field)] if direct_fields.contains(field.locator()))
                            {
                                CallWrittenMember::DirectField
                            } else {
                                CallWrittenMember::MayTraverseReferent
                            };
                            let sharing = caller_snapshot
                                .and_then(|snapshot| {
                                    call_storage_indexes.get(snapshot.procedure()).map(|index| {
                                        argument_shares_storage_with_formal(
                                            actual,
                                            mapping_value.mode(),
                                            member,
                                            snapshot,
                                            index,
                                        )
                                    })
                                })
                                .unwrap_or(CallStorageSharing::Unknown);
                            match sharing {
                                CallStorageSharing::Isolated => {}
                                CallStorageSharing::Shares | CallStorageSharing::Unknown
                                    if mapping_value.preserves_reference_identity() =>
                                {
                                    writeback_locations.push(formal_location.clone());
                                }
                                CallStorageSharing::Shares | CallStorageSharing::Unknown => {
                                    complete = false;
                                }
                            }
                        }
                        if !writeback_locations.is_empty() {
                            let mut writeback = WritebackCallLocationRules {
                                output: &mut *output,
                                formals: &writeback_locations,
                                snapshot: caller_snapshot,
                                reached: vec![false; writeback_locations.len()],
                            };
                            complete &= append_projected_location_rules(
                                ProjectedLocationRuleInputs {
                                    bindings,
                                    actual,
                                    mapping_proof,
                                    mapping_completeness,
                                    kind: CallFlowRuleKind::NormalReturn,
                                    callee_locations: &writeback_locations,
                                    caller_snapshot,
                                    max_origins,
                                    path_limits,
                                },
                                caller_origins,
                                &mut writeback,
                            )?;
                            for (index, formal) in writeback_locations.iter().enumerate() {
                                let writes_formal_member = callee_snapshot.relations().iter().any(|relation| {
                                    relation.kind == ValueFlowRelationKind::MemoryStore
                                        && matches!(&relation.target, ValueFlowEndpoint::Location(location)
                                            if formal.origin.location == **location)
                                });
                                if !writes_formal_member {
                                    continue;
                                }
                                if !writeback.reached[index] {
                                    complete = false;
                                }
                            }
                        }
                    }
                }
            }
            CallBinding::NormalReturn { formal, result, .. } => {
                let actual = CallArgumentEndpoint::Value(result.clone());
                let formal_locations = formal_location_carriers(callee_snapshot, formal, demanded);
                complete &= append_projected_location_rules(
                    ProjectedLocationRuleInputs {
                        bindings,
                        actual: &actual,
                        mapping_proof: coverage_proof.clone(),
                        mapping_completeness: coverage_completeness.clone(),
                        kind: CallFlowRuleKind::NormalReturn,
                        callee_locations: &formal_locations,
                        caller_snapshot,
                        max_origins,
                        path_limits,
                    },
                    caller_origins,
                    output,
                )?;
            }
            CallBinding::ImplicitArgument { .. } | CallBinding::ExceptionalReturn { .. } => {}
        }
    }
    Ok(complete)
}

fn append_global_call_location_rules(
    bindings: &CallBindings,
    snapshots: &[ValueFlowInput<ValueFlowSnapshot>],
    global_reach: &GlobalLocationReach<'_>,
    output: &mut InitialCallLocationRules<'_>,
) -> Result<(), ValueFlowPlanError> {
    if snapshot_for_procedure(snapshots, bindings.callee()).is_none() {
        return Ok(());
    }
    let (coverage_proof, coverage_completeness) = binding_coverage_quality(bindings);
    // A global location is named identically in caller and callee, so it needs
    // no formal/actual mapping: every global the callee closure touches passes
    // through the call unchanged, and the callee's own stores and loads decide
    // what survives. Proof and completeness follow the candidate and the
    // binding coverage, so a non-exhaustive candidate stays partial.
    if let Some(globals) = global_reach.get(&bindings.callee().durable_key()) {
        let count = globals
            .len()
            .checked_mul(3)
            .ok_or(ValueFlowPlanError::LimitExceeded)?;
        // Reserve the entire batch before any owned endpoint or rule clones.
        output.admission.admit(count)?;
        let proof = merge_call_rule_proof(&coverage_proof, bindings.candidate().proof().clone());
        let completeness = merge_call_rule_completeness(
            &coverage_completeness,
            bindings.candidate().completeness().clone(),
        );
        for location in globals {
            for kind in [
                CallFlowRuleKind::Call,
                CallFlowRuleKind::NormalReturn,
                CallFlowRuleKind::ExceptionalReturn,
            ] {
                output.rules.push(
                    CallLocationRule {
                        bindings,
                        kind,
                        source: location,
                        target: location,
                        proof: proof.clone(),
                        completeness: completeness.clone(),
                    }
                    .into_owned(output.admission),
                );
            }
        }
    }
    Ok(())
}

/// Query-local private construction limits, separate from SemanticBudget and
/// SolverBudget. Excessive intermediate work can refuse a final-size-fitting
/// plan with LimitExceeded; this is not cancellation or semantic ROWS usage.
struct GlobalLocationConstruction {
    edges: PlanRelationAdmission,
    work: PlanRelationAdmission,
    #[cfg(test)]
    retained_edges: usize,
    #[cfg(test)]
    setup_visits: usize,
    #[cfg(test)]
    dirty_visits: usize,
    #[cfg(test)]
    scheduling_visits: usize,
    #[cfg(test)]
    forward_schedules: usize,
    #[cfg(test)]
    backward_schedules: usize,
    #[cfg(test)]
    delta_attempts: usize,
}

impl GlobalLocationConstruction {
    fn new(limit: usize) -> Self {
        Self {
            edges: PlanRelationAdmission::new(limit),
            work: PlanRelationAdmission::new(limit),
            #[cfg(test)]
            retained_edges: 0,
            #[cfg(test)]
            setup_visits: 0,
            #[cfg(test)]
            dirty_visits: 0,
            #[cfg(test)]
            scheduling_visits: 0,
            #[cfg(test)]
            forward_schedules: 0,
            #[cfg(test)]
            backward_schedules: 0,
            #[cfg(test)]
            delta_attempts: 0,
        }
    }
}

/// Global locations in each procedure's closure, keyed by procedure.
type GlobalLocationReach<'snapshot> =
    HashMap<crate::analyzer::semantic::DurableProcedureKey, Box<[&'snapshot AbstractLocation]>>;

/// The global locations each procedure's closure can touch: those named by its
/// own snapshot relations, plus those of every callee it binds, to a fixed
/// point so transitive callees and recursion are covered.
///
/// Each procedure keeps its locations in first-seen order, which follows the
/// canonical snapshot and binding order, so the rules emitted from it do not
/// depend on hash iteration order. A per-procedure set answers membership.
/// Borrowed cells are limited independently of emitted rows: excessive
/// intermediate closure construction can reject a final-size-fitting plan.
fn global_location_reach<'snapshot>(
    snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
    bindings: &[ValueFlowInput<CallBindings>],
    membership_admission: &mut PlanRelationAdmission,
    construction: &mut GlobalLocationConstruction,
) -> Result<GlobalLocationReach<'snapshot>, ValueFlowPlanError> {
    #[derive(Default)]
    struct Reach<'snapshot> {
        ordered: Vec<&'snapshot AbstractLocation>,
        seen: HashSet<&'snapshot AbstractLocation>,
    }
    impl<'snapshot> Reach<'snapshot> {
        fn insert(
            &mut self,
            location: &'snapshot AbstractLocation,
            admission: &mut PlanRelationAdmission,
        ) -> Result<bool, ValueFlowPlanError> {
            if self.seen.contains(location) {
                return Ok(false);
            }
            admission.admit(1)?;
            self.seen.insert(location);
            self.ordered.push(location);
            #[cfg(test)]
            {
                admission.materialized_memberships += 1;
            }
            Ok(true)
        }
    }
    let mut reach: HashMap<crate::analyzer::semantic::DurableProcedureKey, Reach> =
        HashMap::default();
    for input in snapshots {
        let entry = reach
            .entry(input.value().procedure().durable_key())
            .or_default();
        for relation in input.value().relations() {
            for endpoint in [&relation.source, &relation.target] {
                if let ValueFlowEndpoint::Location(location) = endpoint
                    && is_global_root(location.path().root())
                    && !is_procedure_scoped_static(
                        location.path().root(),
                        input
                            .value()
                            .procedure()
                            .semantics()
                            .locator()
                            .declaration(),
                    )
                {
                    entry.insert(location, membership_admission)?;
                }
            }
        }
    }
    struct Edge {
        caller: crate::analyzer::semantic::DurableProcedureKey,
        callee: crate::analyzer::semantic::DurableProcedureKey,
        consumed: usize,
    }
    let mut edges = Vec::new();
    let mut consumers: HashMap<_, Vec<(usize, usize)>> = HashMap::default();
    let mut current = std::collections::BTreeSet::new();
    let mut next = std::collections::BTreeSet::new();
    for (rank, input) in bindings.iter().enumerate() {
        // Charge even self edges and empty binding payloads before setup.
        construction.work.admit(1)?;
        #[cfg(test)]
        {
            construction.setup_visits += 1;
        }
        let caller = input.value().call().procedure().durable_key();
        let callee = input.value().callee().durable_key();
        if caller == callee {
            continue;
        }
        // Bound reverse edges before allocating their index/cursor entries.
        // Even empty no-argument bindings need resident graph bookkeeping.
        construction.edges.admit(1)?;
        construction.work.admit(1)?; // Initial dirty-rank scheduling visit.
        let index = edges.len();
        edges.push(Edge {
            caller,
            callee: callee.clone(),
            consumed: 0,
        });
        consumers.entry(callee).or_default().push((rank, index));
        #[cfg(test)]
        {
            construction.retained_edges += 1;
            construction.scheduling_visits += 1;
        }
        current.insert((rank, index));
    }
    // Ordered dirty ranks simulate the old full-sweep (round, binding rank)
    // order. A consumed callee prefix can only produce duplicates thereafter.
    // Both sets and all cursors are bounded by the admitted reverse edges.
    while !current.is_empty() || !next.is_empty() {
        if current.is_empty() {
            std::mem::swap(&mut current, &mut next);
        }
        construction.work.admit(1)?;
        let (rank, index) = current.pop_first().expect("a dirty round is nonempty");
        #[cfg(test)]
        {
            construction.dirty_visits += 1;
        }
        let edge = &mut edges[index];
        let mut entry = reach.remove(&edge.caller).unwrap_or_default();
        let mut changed = false;
        if let Some(inherited) = reach.get(&edge.callee) {
            let end = inherited.ordered.len();
            debug_assert!(edge.consumed <= end, "global closure membership only grows");
            for location in &inherited.ordered[edge.consumed..end] {
                construction.work.admit(1)?;
                #[cfg(test)]
                {
                    construction.delta_attempts += 1;
                }
                changed |= entry.insert(location, membership_admission)?;
            }
            edge.consumed = end;
        }
        reach.insert(edge.caller.clone(), entry);
        if changed {
            for &(consumer_rank, consumer) in consumers.get(&edge.caller).into_iter().flatten() {
                construction.work.admit(1)?;
                #[cfg(test)]
                {
                    construction.scheduling_visits += 1;
                }
                if consumer_rank > rank {
                    #[cfg(test)]
                    {
                        construction.forward_schedules += 1;
                    }
                    current.insert((consumer_rank, consumer));
                } else {
                    #[cfg(test)]
                    {
                        construction.backward_schedules += 1;
                    }
                    next.insert((consumer_rank, consumer));
                }
            }
        }
    }
    Ok(reach
        .into_iter()
        .map(|(key, entry)| (key, entry.ordered.into_boxed_slice()))
        .collect())
}

/// Spell one callee member selector the way the caller spells the same member.
///
/// A member locator carries the enclosing declaration chain of the *use site*,
/// which is why the storage key in
/// [`crate::dataflow::reusable_summary::SummaryLocationKey`]
/// deliberately leaves that chain out: one field declaration is shared by
/// accesses from different procedures. Grafting the callee's spelling onto a
/// caller root would therefore build a location the caller never names, and the
/// caller's own store or load of that member could never meet it. Respelling
/// keeps the declaration-backed identity -- path, language, role and anchor --
/// and takes only the accessor chain from the caller. A member declared outside
/// the caller's own artifact keeps its spelling, because the caller has no
/// scope to name it in.
fn caller_member_selector(selector: &AccessSelector, caller: &ProcedureHandle) -> AccessSelector {
    let AccessSelector::Field(member) = selector else {
        return selector.clone();
    };
    if !Arc::ptr_eq(member.scope(), caller.artifact()) {
        return selector.clone();
    }
    let locator = member.locator();
    let respelled = crate::analyzer::semantic::SemanticLocator::new(
        locator.mount(),
        locator.path().clone(),
        locator.language(),
        caller.semantics().locator().declaration().clone(),
        locator.role(),
        locator.anchor(),
    );
    crate::analyzer::semantic::ScopedSemanticLocator::new(member.scope().clone(), respelled)
        .map_or_else(|_| selector.clone(), AccessSelector::Field)
}

/// Match two already retained member locations beneath one proven capture cell.
/// Exact index handles can differ across procedures only when their typed
/// constant payload establishes equality. Opaque constants and dynamic values
/// do not establish it; unequal strings can still be unresolved spellings.
pub(crate) fn is_capture_location_projection(
    cell: &AbstractLocation,
    source: &AbstractLocation,
    target: &AbstractLocation,
    producer: &ProcedureHandle,
) -> bool {
    if source.path().root() != cell.path().root()
        || !source.path().is_exact()
        || !target.path().is_exact()
        || source.path().selectors().len() != target.path().selectors().len()
    {
        return false;
    }
    source.path().selectors().iter().zip(target.path().selectors()).all(|(source, target)| {
        use crate::analyzer::semantic::IndexSelector;
        match (source, target) {
            (AccessSelector::Index(IndexSelector::Exact(source)),
             AccessSelector::Index(IndexSelector::Exact(target))) => {
                match (source.procedure().semantics().value(source.id()),
                       target.procedure().semantics().value(target.id())) {
                    (Some(source), Some(target)) => matches!(
                        (&source.kind, &target.kind),
                        (SemanticValueKind::ConstantString(left), SemanticValueKind::ConstantString(right)) if left == right
                    ),
                    _ => false,
                }
            }
            _ => *source == caller_member_selector(target, producer),
        }
    })
}

fn substitute_call_location(
    actual: &AbstractLocation,
    formal: &AbstractLocation,
    caller: &ProcedureHandle,
    caller_snapshot: Option<&ValueFlowSnapshot>,
    limits: OracleLimits,
    actual_root: Option<&AccessPathRoot>,
    retained_component_fields: &[AccessSelector],
) -> Result<(AbstractLocation, bool), ValueFlowPlanError> {
    let mut selectors = actual.path().selectors().to_vec();
    let mut lossy = !actual.path().is_exact() || !formal.path().is_exact();
    for selector in formal.path().selectors() {
        selectors.push(match selector {
            AccessSelector::Field(_) => {
                // A declaration-backed field can already have the callee's
                // spelling in the caller. Prefer that retained spelling when
                // it is observed under this actual root; changing its
                // declaration chain would disconnect the call rule from the
                // caller's own member stores and loads.
                let retained_in_caller = caller_snapshot.is_some_and(|snapshot| {
                    snapshot.relations().iter().any(|relation| {
                        [&relation.source, &relation.target]
                            .into_iter()
                            .any(|endpoint| {
                                let ValueFlowEndpoint::Location(location) = endpoint else {
                                    return false;
                                };
                                location.path().root() == actual.path().root()
                                    && location.path().selectors().starts_with(&selectors)
                                    && location.path().selectors().get(selectors.len())
                                        == Some(selector)
                            })
                    })
                });
                if retained_component_fields.contains(selector)
                    || (actual_root == Some(actual.path().root()) && retained_in_caller)
                {
                    selector.clone()
                } else {
                    caller_member_selector(selector, caller)
                }
            }
            AccessSelector::Property(property) => AccessSelector::Property(property.clone()),
            AccessSelector::Index(crate::analyzer::semantic::IndexSelector::Constant(value)) => {
                AccessSelector::Index(crate::analyzer::semantic::IndexSelector::Constant(*value))
            }
            AccessSelector::Index(crate::analyzer::semantic::IndexSelector::Any) => {
                lossy = true;
                AccessSelector::Index(crate::analyzer::semantic::IndexSelector::Any)
            }
            AccessSelector::Index(crate::analyzer::semantic::IndexSelector::Exact(_)) => {
                // The exact index handle belongs to the callee procedure. A
                // caller plan cannot retain it after root substitution; the
                // structured wildcard is the precise bounded approximation.
                lossy = true;
                AccessSelector::Index(crate::analyzer::semantic::IndexSelector::Any)
            }
        });
    }
    if selectors.len() > limits.access_path_length() {
        selectors.truncate(limits.access_path_length());
        lossy = true;
    }
    let tail = if lossy
        || actual.path().tail() == AccessPathTail::Summary
        || formal.path().tail() == AccessPathTail::Summary
    {
        AccessPathTail::Summary
    } else {
        AccessPathTail::Exact
    };
    let root = actual.path().root().clone();
    let object = AbstractObject::new(root.clone(), actual.object().cardinality())
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    let path = AccessPath::bounded(root, selectors, tail, limits)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    let location = AbstractLocation::new(object, path)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    Ok((location, lossy))
}

fn append_call_rules(
    bindings: &CallBindings,
    ids: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
    output: &mut Vec<CallFlowRule>,
) -> Result<(), ValueFlowPlanError> {
    let candidate_proof = bindings.candidate().proof();
    let candidate_completeness = bindings.candidate().completeness();
    let mut append = |kind,
                      source: ValueFlowCarrier,
                      target: ValueFlowCarrier,
                      proof,
                      completeness,
                      transfer| {
        output.push(CallFlowRule {
            context: bindings.context().clone(),
            call: bindings.call().clone(),
            callee: bindings.callee().clone(),
            kind,
            transfer,
            source: *ids.get(&source).ok_or(ValueFlowPlanError::MissingCarrier)?,
            target: *ids.get(&target).ok_or(ValueFlowPlanError::MissingCarrier)?,
            proof: merge_call_rule_proof(candidate_proof, proof),
            completeness: merge_call_rule_completeness(candidate_completeness, completeness),
        });
        Ok::<_, ValueFlowPlanError>(())
    };
    visit_call_rule_bindings(bindings, &mut append)
}

fn visit_call_rule_bindings(
    bindings: &CallBindings,
    mut visit: impl FnMut(
        CallFlowRuleKind,
        ValueFlowCarrier,
        ValueFlowCarrier,
        ProofStatus,
        EvidenceCompleteness,
        Option<ValueTransfer>,
    ) -> Result<(), ValueFlowPlanError>,
) -> Result<(), ValueFlowPlanError> {
    for binding in bindings.bindings() {
        match binding {
            CallBinding::Receiver { actual, formal, .. } => visit(
                CallFlowRuleKind::Call,
                ValueFlowCarrier::for_value(actual.clone()),
                ValueFlowCarrier::Port(formal.clone()),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                None,
            )?,
            CallBinding::ArgumentGroup(group) => {
                for mapping in group.mappings() {
                    // Exact mapping proves value dependence independently of
                    // conversion typing. Alias transport is separately gated
                    // by preserves_reference_identity in location lowering.
                    visit(
                        CallFlowRuleKind::Call,
                        argument_carrier(mapping.value().actual())?,
                        ValueFlowCarrier::Port(mapping.value().formal().clone()),
                        mapping.proof().clone(),
                        mapping.completeness().clone(),
                        mapping.value().transfer(),
                    )?;
                }
            }
            CallBinding::ImplicitArgument { source, formal, .. } => visit(
                CallFlowRuleKind::Call,
                ValueFlowCarrier::for_value(source.clone()),
                ValueFlowCarrier::Port(formal.clone()),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                None,
            )?,
            CallBinding::NormalReturn { formal, result, .. } => visit(
                CallFlowRuleKind::NormalReturn,
                ValueFlowCarrier::Port(formal.clone()),
                ValueFlowCarrier::for_value(result.clone()),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                None,
            )?,
            CallBinding::ExceptionalReturn { formal, result, .. } => visit(
                CallFlowRuleKind::ExceptionalReturn,
                ValueFlowCarrier::Port(formal.clone()),
                ValueFlowCarrier::for_value(result.clone()),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
                None,
            )?,
        }
    }
    Ok(())
}

fn merge_call_rule_proof(candidate: &ProofStatus, binding: ProofStatus) -> ProofStatus {
    match (candidate, binding) {
        (ProofStatus::Proven, binding) => binding,
        (candidate @ ProofStatus::Unproven(_), ProofStatus::Proven) => candidate.clone(),
        (ProofStatus::Unproven(candidate), ProofStatus::Unproven(binding)) => {
            ProofStatus::Unproven(format!("{candidate}; {binding}").into())
        }
    }
}

fn merge_call_rule_completeness(
    candidate: &EvidenceCompleteness,
    binding: EvidenceCompleteness,
) -> EvidenceCompleteness {
    match (candidate, binding) {
        (EvidenceCompleteness::Complete, binding) => binding,
        (candidate @ EvidenceCompleteness::Partial(_), EvidenceCompleteness::Complete) => {
            candidate.clone()
        }
        (EvidenceCompleteness::Partial(candidate), EvidenceCompleteness::Partial(binding)) => {
            EvidenceCompleteness::Partial(format!("{candidate}; {binding}").into())
        }
    }
}

fn build_local_rule_point_index(rules: &[LocalFlowRule]) -> LocalRulePointIndex {
    let mut by_point = HashMap::<ProgramPointHandle, Vec<usize>>::default();
    for (index, rule) in rules.iter().enumerate() {
        by_point.entry(rule.point.clone()).or_default().push(index);
    }
    // `rules` is canonicalized in forward event order. Keep each bucket in
    // that order; the backward accessor reverses it while reading so strong
    // updates are still followed by weak rules at the same target.
    let by_point = by_point
        .into_iter()
        .map(|(point, positions)| (point, positions.into_boxed_slice()))
        .collect();
    LocalRulePointIndex { by_point }
}

fn build_call_rule_reverse_index(rules: &[CallFlowRule]) -> CallRuleReverseIndex {
    let mut by_target = HashMap::<CallRuleTargetKey, Vec<usize>>::default();
    for (index, rule) in rules.iter().enumerate() {
        by_target
            .entry(CallRuleTargetKey {
                call: rule.call.clone(),
                callee: rule.callee.clone(),
                kind: rule.kind,
                target: rule.target,
            })
            .or_default()
            .push(index);
    }
    CallRuleReverseIndex {
        by_target: by_target
            .into_iter()
            .map(|(key, positions)| (key, positions.into_boxed_slice()))
            .collect(),
    }
}

fn build_observation_index<T>(
    observations: &[T],
    key: impl Fn(&T) -> ObservationKey,
) -> ObservationIndex {
    let mut by_point_phase = HashMap::<ObservationKey, Vec<usize>>::default();
    for (index, observation) in observations.iter().enumerate() {
        by_point_phase
            .entry(key(observation))
            .or_default()
            .push(index);
    }
    ObservationIndex {
        by_point_phase: by_point_phase
            .into_iter()
            .map(|(key, positions)| (key, positions.into_boxed_slice()))
            .collect(),
    }
}

fn argument_carrier(
    endpoint: &CallArgumentEndpoint,
) -> Result<ValueFlowCarrier, ValueFlowPlanError> {
    match endpoint {
        CallArgumentEndpoint::Value(value) => Ok(ValueFlowCarrier::for_value(value.clone())),
        CallArgumentEndpoint::Location { location, .. } => {
            let endpoint = ValueFlowEndpoint::for_path(location.path().clone())
                .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
            Ok(ValueFlowCarrier::from(endpoint))
        }
    }
}

fn build_call_fallback_profiles(
    mut procedures: Vec<&ProcedureHandle>,
    carrier_ids: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
    carrier_components: &[usize],
) -> Vec<CallFallbackProfile> {
    procedures.sort_by(|left, right| compare_procedures(left, right));
    procedures.dedup_by(|left, right| *left == *right);
    let mut profiles = Vec::new();
    for procedure in procedures {
        for row in procedure.semantics().call_sites() {
            let Some(call) = procedure.call_site_handle(row.id) else {
                continue;
            };
            let mut input_values = Vec::with_capacity(row.arguments.len().saturating_add(1));
            if let Some(receiver) = row.receiver.and_then(|value| procedure.value_handle(value)) {
                input_values.push(receiver);
            }
            input_values.extend(
                row.arguments
                    .iter()
                    .filter_map(|argument| procedure.value_handle(argument.value)),
            );

            let mut inputs = input_values
                .iter()
                .filter_map(|value| {
                    carrier_ids
                        .get(&ValueFlowCarrier::for_value(value.clone()))
                        .copied()
                })
                .collect::<Vec<_>>();
            let mut input_components = inputs
                .iter()
                .map(|carrier| carrier_components[carrier.index()])
                .collect::<Vec<_>>();
            input_components.sort_unstable();
            input_components.dedup();
            inputs.sort_unstable();
            inputs.dedup();
            let result_carrier = |value| {
                procedure.value_handle(value).and_then(|value| {
                    carrier_ids
                        .get(&ValueFlowCarrier::for_value(value))
                        .copied()
                })
            };
            profiles.push(CallFallbackProfile {
                call,
                inputs: inputs.into_boxed_slice(),
                reachable_components: input_components.into_boxed_slice(),
                normal_output: row.result.and_then(result_carrier),
                exceptional_output: row.thrown.and_then(result_carrier),
            });
        }
    }
    profiles.sort_by(|left, right| compare_calls(&left.call, &right.call));
    profiles
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct FallbackLocationIndex {
    by_component: HashMap<usize, Vec<ValueFlowCarrierId>>,
    bounded_globals: Vec<ValueFlowCarrierId>,
    location_components: HashMap<ValueFlowCarrierId, usize>,
}

impl FallbackLocationIndex {
    fn retained_heap_bytes(&self) -> usize {
        let by_component = self
            .by_component
            .capacity()
            .saturating_mul(
                std::mem::size_of::<(usize, Vec<ValueFlowCarrierId>)>().saturating_add(1),
            )
            .saturating_add(
                self.by_component
                    .values()
                    .map(|carriers| {
                        carriers
                            .capacity()
                            .saturating_mul(std::mem::size_of::<ValueFlowCarrierId>())
                    })
                    .fold(0usize, usize::saturating_add),
            );
        let bounded_globals = self
            .bounded_globals
            .capacity()
            .saturating_mul(std::mem::size_of::<ValueFlowCarrierId>());
        let location_components = self
            .location_components
            .capacity()
            .saturating_mul(std::mem::size_of::<(ValueFlowCarrierId, usize)>().saturating_add(1));
        by_component
            .saturating_add(bounded_globals)
            .saturating_add(location_components)
    }
}

/// A root whose identity does not belong to one procedure activation: a
/// static, a type summary, a module object, an external or runtime object, or a
/// call substitution. Such a location is visible to every procedure that names
/// it, so it crosses call boundaries unchanged. Both the unmodeled-call fallback
/// index and the modeled call rules treat these roots as global (#11031).
fn is_global_root(root: &AccessPathRoot) -> bool {
    matches!(
        root,
        AccessPathRoot::Static(_)
            | AccessPathRoot::TypeSummary(_)
            | AccessPathRoot::ModuleObject(_)
            | AccessPathRoot::External(_)
            | AccessPathRoot::RuntimeObject(_)
            | AccessPathRoot::CallSubstitution { .. }
    )
}

/// A static whose locator names the procedure that mentions it, rather than a
/// declaring type or file, has an occurrence-scoped identity: no other
/// procedure's mention of the same name compares equal, and an unresolved
/// package-level name takes this shape. Carrying it through calls would only
/// join the activations of the one procedure that named it, so it is not a
/// location shared across calls (#11031).
fn is_procedure_scoped_static(root: &AccessPathRoot, procedure: &DeclarationLocator) -> bool {
    matches!(root, AccessPathRoot::Static(locator) if locator.locator().declaration() == procedure)
}

fn build_fallback_location_index(
    carriers: &[ValueFlowCarrier],
    carrier_ids: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
    carrier_components: &[usize],
) -> FallbackLocationIndex {
    let mut index = FallbackLocationIndex::default();
    for (position, carrier) in carriers.iter().enumerate() {
        let ValueFlowCarrier::Location(location) = carrier else {
            continue;
        };
        let id = ValueFlowCarrierId::try_from_index(position)
            .expect("canonical carrier count is bounded before fallback indexing");
        let root = location.path().root();
        if is_global_root(root) {
            index.bounded_globals.push(id);
        } else if let Some(component) = root_carrier(root)
            .and_then(|carrier| carrier_ids.get(&carrier).copied())
            .map(|carrier| carrier_components[carrier.index()])
        {
            index.location_components.insert(id, component);
            index.by_component.entry(component).or_default().push(id);
        }
    }
    index.bounded_globals.sort_unstable();
    for locations in index.by_component.values_mut() {
        locations.sort_unstable();
    }
    index
}

fn root_carrier(root: &AccessPathRoot) -> Option<ValueFlowCarrier> {
    match root {
        // Field paths are durable object identities, but they are not backed
        // by a value-flow carrier row in this index.
        AccessPathRoot::FieldPath { .. } => None,
        AccessPathRoot::Value(value) => Some(ValueFlowCarrier::for_value(value.clone())),
        AccessPathRoot::CallResult(result) => {
            Some(ValueFlowCarrier::for_value(result.result().clone()))
        }
        AccessPathRoot::ProcedurePort(port) | AccessPathRoot::CaptureSlot(port) => {
            Some(ValueFlowCarrier::Port(port.clone()))
        }
        AccessPathRoot::Allocation(allocation) => allocation
            .procedure()
            .semantics()
            .allocation(allocation.id())
            .and_then(|row| allocation.procedure().value_handle(row.result))
            .map(ValueFlowCarrier::for_value),
        AccessPathRoot::LexicalCell(location) => location
            .procedure()
            .semantics()
            .memory_location(location.id())
            .and_then(|row| match row.kind {
                MemoryLocationKind::LexicalCell { binding } => {
                    location.procedure().value_handle(binding)
                }
                _ => None,
            })
            .map(ValueFlowCarrier::for_value),
        AccessPathRoot::Static(_)
        | AccessPathRoot::TypeSummary(_)
        | AccessPathRoot::ModuleObject(_)
        | AccessPathRoot::External(_)
        | AccessPathRoot::RuntimeObject(_)
        | AccessPathRoot::CallSubstitution { .. } => None,
    }
}

fn build_carrier_components(carrier_count: usize, local_rules: &[LocalFlowRule]) -> Vec<usize> {
    fn find_root(parents: &mut [usize], mut index: usize) -> usize {
        while parents[index] != index {
            parents[index] = parents[parents[index]];
            index = parents[index];
        }
        index
    }

    let mut parents = (0..carrier_count).collect::<Vec<_>>();
    let mut ranks = vec![0_u8; carrier_count];
    for rule in local_rules {
        let source = find_root(&mut parents, rule.source.index());
        let target = find_root(&mut parents, rule.target.index());
        if source == target {
            continue;
        }
        match ranks[source].cmp(&ranks[target]) {
            Ordering::Less => parents[source] = target,
            Ordering::Greater => parents[target] = source,
            Ordering::Equal => {
                parents[target] = source;
                ranks[source] = ranks[source].saturating_add(1);
            }
        }
    }
    (0..carrier_count)
        .map(|index| find_root(&mut parents, index))
        .collect()
}

fn compare_snapshots(left: &ValueFlowSnapshot, right: &ValueFlowSnapshot) -> Ordering {
    compare_procedures(left.procedure(), right.procedure()).then_with(|| {
        compare_call_contexts(left.context().calls(), right.context().calls()).then_with(|| {
            left.context()
                .was_truncated()
                .cmp(&right.context().was_truncated())
        })
    })
}

fn compare_bindings(left: &CallBindings, right: &CallBindings) -> Ordering {
    compare_calls(left.call(), right.call())
        .then_with(|| compare_procedures(left.callee(), right.callee()))
        .then_with(|| compare_call_contexts(left.context().calls(), right.context().calls()))
        .then_with(|| {
            left.context()
                .was_truncated()
                .cmp(&right.context().was_truncated())
        })
}

fn compare_call_contexts(left: &[CallSiteHandle], right: &[CallSiteHandle]) -> Ordering {
    left.iter()
        .zip(right)
        .find_map(|(left, right)| {
            let ordering = compare_calls(left, right);
            (ordering != Ordering::Equal).then_some(ordering)
        })
        .unwrap_or_else(|| left.len().cmp(&right.len()))
}

/// Flag every rule that joins at its target instead of killing it, deciding
/// each (point, event, target) group with `joins_same_event_alternatives`.
/// `rules` is sorted by `compare_local_rules`, so one event's rules are
/// contiguous and its supplements come last.
fn mark_same_event_joins(rules: &mut [LocalFlowRule]) {
    for event in rules.chunk_by_mut(|left, right| {
        left.point == right.point && left.event_index == right.event_index
    }) {
        debug_assert!(
            event.is_sorted_by_key(|rule| is_same_event_supplement(rule.kind)),
            "an event's supplements follow its alternatives"
        );
        let targets = event
            .iter()
            .map(|rule| {
                same_event_rule(
                    rule.kind,
                    rule.source,
                    rule.target,
                    rule.strong_update,
                    rule.direct_cell_overwrite,
                )
            })
            .collect::<Vec<_>>();
        for (rule, joins) in event
            .iter_mut()
            .zip(joins_same_event_alternatives(&targets))
        {
            rule.joins_same_event_alternative = joins;
        }
    }
}

fn compare_local_rules(left: &LocalFlowRule, right: &LocalFlowRule) -> Ordering {
    compare_points(&left.point, &right.point)
        .then_with(|| left.event_index.cmp(&right.event_index))
        // A supplement follows the event's alternatives, so a kill among them
        // cannot erase what it adds.
        .then_with(|| {
            is_same_event_supplement(left.kind).cmp(&is_same_event_supplement(right.kind))
        })
        .then_with(|| left.source.cmp(&right.source))
        .then_with(|| left.target.cmp(&right.target))
        .then_with(|| relation_kind_rank(left.kind).cmp(&relation_kind_rank(right.kind)))
        .then_with(|| transfer_rank(left.transfer).cmp(&transfer_rank(right.transfer)))
        .then_with(|| left.policy_local.cmp(&right.policy_local))
}

fn transfer_rank(transfer: Option<ValueTransfer>) -> (u8, u8, u32, StableDigest) {
    use crate::analyzer::semantic::{
        MoveInvalidation, TransferKind, TransferOperation, ValuePreservation,
    };

    let Some(transfer) = transfer else {
        return (0, 0, 0, StableDigest::from_array([0; 32]));
    };
    let zero_digest = StableDigest::from_array([0; 32]);
    let (operation, call_site, conversion) = match transfer.operation {
        TransferOperation::None => (0, 0, zero_digest),
        TransferOperation::CallSite(call) => (1, call.get(), zero_digest),
        TransferOperation::Unknown => (2, 0, zero_digest),
        TransferOperation::CallArgumentConversion(conversion) => (3, 0, conversion),
        TransferOperation::ValueCarrierAdaptation(adaptation) => (4, 0, adaptation),
    };
    let kind = match transfer.kind {
        TransferKind::Copy => 1,
        TransferKind::AggregateCopy => 2,
        TransferKind::Move {
            invalidation: MoveInvalidation::Invalidated,
        } => 3,
        TransferKind::Move {
            invalidation: MoveInvalidation::Unknown,
        } => 4,
        TransferKind::Conversion {
            preservation: ValuePreservation::Identity,
        } => 5,
        TransferKind::Conversion {
            preservation: ValuePreservation::Preserving,
        } => 6,
        TransferKind::Conversion {
            preservation: ValuePreservation::Changing,
        } => 7,
        TransferKind::Boxing => 8,
        TransferKind::Unboxing => 9,
    };
    (kind, operation, call_site, conversion)
}

fn same_local_rules(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.local_rules.len() == right.local_rules.len()
        && left
            .local_rules
            .iter()
            .zip(&right.local_rules)
            .all(|(left_rule, right_rule)| {
                left_rule.point == right_rule.point
                    && left_rule.event_index == right_rule.event_index
                    && left_rule.kind == right_rule.kind
                    && left_rule.transfer == right_rule.transfer
                    && left.carrier_keys[left_rule.source.index()]
                        == right.carrier_keys[right_rule.source.index()]
                    && left.carrier_keys[left_rule.target.index()]
                        == right.carrier_keys[right_rule.target.index()]
                    && left_rule.proof == right_rule.proof
                    && left_rule.completeness == right_rule.completeness
                    && left_rule.policy_local == right_rule.policy_local
                    && left_rule.strong_update == right_rule.strong_update
                    && left_rule.direct_cell_overwrite == right_rule.direct_cell_overwrite
                    && left_rule.joins_same_event_alternative
                        == right_rule.joins_same_event_alternative
            })
}

fn same_call_rules(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.call_rules.len() == right.call_rules.len()
        && left
            .call_rules
            .iter()
            .zip(&right.call_rules)
            .all(|(left_rule, right_rule)| {
                left_rule.context == right_rule.context
                    && left_rule.call == right_rule.call
                    && left_rule.callee == right_rule.callee
                    && left_rule.kind == right_rule.kind
                    && left_rule.transfer == right_rule.transfer
                    && left.carrier_keys[left_rule.source.index()]
                        == right.carrier_keys[right_rule.source.index()]
                    && left.carrier_keys[left_rule.target.index()]
                        == right.carrier_keys[right_rule.target.index()]
                    && left_rule.proof == right_rule.proof
                    && left_rule.completeness == right_rule.completeness
            })
}

fn same_summary_location_bindings(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.summary_location_bindings.len() == right.summary_location_bindings.len()
        && left
            .summary_location_bindings
            .iter()
            .zip(&right.summary_location_bindings)
            .all(|(left_binding, right_binding)| {
                left_binding.call == right_binding.call
                    && left_binding.port == right_binding.port
                    && left_binding
                        .carrier
                        .map(|carrier| &left.carrier_keys[carrier.index()])
                        == right_binding
                            .carrier
                            .map(|carrier| &right.carrier_keys[carrier.index()])
            })
}

fn same_conditional_source_specs(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    let a = left
        .source_key_order
        .iter()
        .map(|id| &left.sources[id.index()])
        .filter(|source| source.activation_triggers.is_some())
        .collect::<Vec<_>>();
    let b = right
        .source_key_order
        .iter()
        .map(|id| &right.sources[id.index()])
        .filter(|source| source.activation_triggers.is_some())
        .collect::<Vec<_>>();
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(a, b)| same_source_spec(left, &a.spec, right, &b.spec))
}

// Full plan equality must preserve source coordinates: retained solver facts
// name insertion IDs. Propagation compatibility separately compares keys.
fn same_source_specs(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.sources.len() == right.sources.len()
        && left.sources.iter().zip(&right.sources).all(|(a, b)| {
            a.id == b.id
                && a.carrier == b.carrier
                && same_source_spec(left, &a.spec, right, &b.spec)
        })
}

fn same_keyed_source_specs(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.sources.len() == right.sources.len()
        && left
            .source_key_order
            .iter()
            .zip(&right.source_key_order)
            .all(|(a, b)| {
                let a = &left.sources[a.index()];
                let b = &right.sources[b.index()];
                a.carrier == b.carrier && same_source_spec(left, &a.spec, right, &b.spec)
            })
}

fn same_source_spec(
    left: &ValueFlowPlan,
    a: &ValueFlowSourceSpec,
    right: &ValueFlowPlan,
    b: &ValueFlowSourceSpec,
) -> bool {
    a.key() == b.key()
        && a.point() == b.point()
        && a.phase() == b.phase()
        && a.carrier() == b.carrier()
        && a.proof() == b.proof()
        && a.completeness() == b.completeness()
        && a.dispatch_obligations() == b.dispatch_obligations()
        && a.selected_entry().map(|entry| entry.identity())
            == b.selected_entry().map(|entry| entry.identity())
        && a.activation_triggers()
            .map(|list| left.source_list_keys(list))
            == b.activation_triggers()
                .map(|list| right.source_list_keys(list))
}

fn hash_source_spec<H: std::hash::Hasher>(
    plan: &ValueFlowPlan,
    spec: &ValueFlowSourceSpec,
    state: &mut H,
) {
    spec.key().hash(state);
    spec.point().hash(state);
    spec.phase().hash(state);
    spec.carrier().hash(state);
    spec.proof().hash(state);
    spec.completeness().hash(state);
    spec.activation_triggers()
        .map(|list| plan.source_list_keys(list))
        .hash(state);
    spec.dispatch_obligations().hash(state);
    if let Some(entry) = spec.selected_entry() {
        // Query-local certificate identity never aliases a plain source plan.
        b"selected-source-entry".hash(state);
        entry.identity().hash(state);
    }
}

fn relation_kind_rank(kind: ValueFlowRelationKind) -> u8 {
    match kind {
        ValueFlowRelationKind::Assignment => 0,
        ValueFlowRelationKind::Parameter => 1,
        ValueFlowRelationKind::Receiver => 2,
        ValueFlowRelationKind::NormalReturn => 3,
        ValueFlowRelationKind::ExceptionalReturn => 4,
        ValueFlowRelationKind::Allocation => 5,
        ValueFlowRelationKind::MemoryLoad => 6,
        ValueFlowRelationKind::MemoryStore => 7,
        ValueFlowRelationKind::Capture => 8,
        ValueFlowRelationKind::LanguageDefined => 9,
        ValueFlowRelationKind::HandlerBinding => 10,
        ValueFlowRelationKind::ContainerCollapse => 11,
        ValueFlowRelationKind::OwnershipUnknown => 12,
    }
}

fn compare_call_rules(left: &CallFlowRule, right: &CallFlowRule) -> Ordering {
    compare_calls(&left.call, &right.call)
        .then_with(|| compare_call_contexts(left.context.calls(), right.context.calls()))
        .then_with(|| {
            left.context
                .was_truncated()
                .cmp(&right.context.was_truncated())
        })
        .then_with(|| compare_procedures(&left.callee, &right.callee))
        .then_with(|| call_rule_rank(left.kind).cmp(&call_rule_rank(right.kind)))
        .then_with(|| transfer_rank(left.transfer).cmp(&transfer_rank(right.transfer)))
        .then_with(|| left.source.cmp(&right.source))
        .then_with(|| left.target.cmp(&right.target))
}

fn merge_duplicate_call_rules(rules: &mut Vec<CallFlowRule>) {
    let mut merged: Vec<CallFlowRule> = Vec::with_capacity(rules.len());
    for rule in rules.drain(..) {
        if let Some(previous) = merged.last_mut()
            && previous.context == rule.context
            && previous.call == rule.call
            && previous.callee == rule.callee
            && previous.kind == rule.kind
            && previous.transfer == rule.transfer
            && previous.source == rule.source
            && previous.target == rule.target
        {
            previous.proof = merge_call_rule_proof(&previous.proof, rule.proof);
            previous.completeness =
                merge_call_rule_completeness(&previous.completeness, rule.completeness);
        } else {
            merged.push(rule);
        }
    }
    *rules = merged;
}

fn call_rule_rank(kind: CallFlowRuleKind) -> u8 {
    match kind {
        CallFlowRuleKind::Call => 0,
        CallFlowRuleKind::NormalReturn => 1,
        CallFlowRuleKind::ExceptionalReturn => 2,
    }
}

// None deliberately emits no bytes: automatic comparison kills retain their identity.
fn push_edge_kill_labels(digest: &mut LengthDelimitedDigest, labels: Option<&TaintClassSet>) {
    if let Some(labels) = labels {
        digest.push(b"edge_kill_labels");
        digest.push(&labels.universe().bytes());
        digest.push(&(labels.class_count() as u64).to_le_bytes());
        for class in labels.iter_dense() {
            digest.push(&class.get().to_le_bytes());
        }
    }
}

fn compare_edge_kills(
    left: &ValueFlowEdgeKillSpec,
    right: &ValueFlowEdgeKillSpec,
    sources: &[ValueFlowSourceSpec],
    lists: &ValueFlowSourceLists,
) -> Ordering {
    compare_points(&left.point, &right.point)
        .then_with(|| left.target.cmp(&right.target))
        .then_with(|| left.kind.label().cmp(right.kind.label()))
        .then_with(|| {
            left.carrier
                .stable_key()
                .ok()
                .cmp(&right.carrier.stable_key().ok())
        })
        .then_with(|| left.labels.cmp(&right.labels))
        .then_with(|| {
            let keys = |list| {
                let mut keys = lists
                    .get(list)
                    .iter()
                    .map(|id| sources[id.index()].key())
                    .collect::<Vec<_>>();
                keys.sort_unstable();
                keys
            };
            keys(left.sources).cmp(&keys(right.sources))
        })
}

fn normalize_summary_edge_kills(
    rows: Vec<ValueFlowEdgeKillSummaryRule>,
) -> Box<[ValueFlowEdgeKillSummaryRule]> {
    let mut normalized = Vec::<ValueFlowEdgeKillSummaryRule>::new();
    for row in rows {
        if let Some(previous) = normalized.last_mut()
            && previous.point == row.point
            && previous.target == row.target
            && previous.kind == row.kind
            && previous.carrier == row.carrier
            && previous.labels == row.labels
        {
            let mut sources = std::mem::take(&mut previous.sources).into_vec();
            sources.extend(row.sources);
            sources.sort_unstable();
            sources.dedup();
            previous.sources = sources.into_boxed_slice();
        } else {
            normalized.push(row);
        }
    }
    normalized.into_boxed_slice()
}

fn normalize_summary_conditional_sources(
    mut rows: Vec<ValueFlowConditionalSourceSummaryRule>,
) -> Box<[ValueFlowConditionalSourceSummaryRule]> {
    rows.sort_by(|left, right| {
        left.point
            .cmp(&right.point)
            .then_with(|| left.phase.cmp(&right.phase))
            .then_with(|| left.key.cmp(&right.key))
            .then_with(|| left.carrier.cmp(&right.carrier))
    });
    rows.dedup();
    rows.into_boxed_slice()
}

fn source_key_order(sources: &[BoundValueFlowSource]) -> Box<[ValueFlowSourceId]> {
    let mut ids = sources.iter().map(|source| source.id).collect::<Vec<_>>();
    ids.sort_unstable_by_key(|id| sources[id.index()].spec.key());
    ids.into_boxed_slice()
}

fn duplicate_source_keys(sources: &[ValueFlowSourceSpec]) -> bool {
    let mut keys = HashSet::default();
    sources.iter().any(|source| !keys.insert(source.key()))
}

fn validate_source_lists(
    sources: &[ValueFlowSourceSpec],
    kills: &[ValueFlowEdgeKillSpec],
    lists: &ValueFlowSourceLists,
) -> Result<(), ValueFlowPlanError> {
    let valid = |list| {
        let ids = lists.get(list);
        !ids.is_empty() && ids.iter().all(|id| id.index() < sources.len())
    };
    for source in sources {
        if source
            .activation_triggers()
            .is_some_and(|list| !valid(list))
        {
            return Err(ValueFlowPlanError::InvalidSourceActivation);
        }
    }
    if kills.iter().any(|kill| !valid(kill.sources)) {
        return Err(ValueFlowPlanError::InvalidEdgeKill);
    }
    Ok(())
}

fn build_edge_kill_index(
    specs: &[ValueFlowEdgeKillSpec],
    carrier_ids: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
) -> Result<EdgeKillIndex, ValueFlowPlanError> {
    let mut by_edge = HashMap::<EdgeKillKey, Vec<BoundValueFlowEdgeKill>>::default();
    for spec in specs {
        let carrier = *carrier_ids
            .get(&spec.carrier)
            .ok_or(ValueFlowPlanError::MissingCarrier)?;
        by_edge
            .entry(EdgeKillKey {
                point: spec.point.clone(),
                target: spec.target,
                kind: spec.kind,
            })
            .or_default()
            .push(BoundValueFlowEdgeKill {
                carrier,
                sources: spec.sources,
                labels: spec.labels.clone(),
            });
    }
    Ok(EdgeKillIndex {
        by_edge: by_edge
            .into_iter()
            .map(|(key, kills)| (key, kills.into_boxed_slice()))
            .collect(),
    })
}

fn adjacent_duplicate<'a, T: Eq + 'a>(mut values: impl Iterator<Item = &'a T>) -> bool {
    let Some(mut previous) = values.next() else {
        return false;
    };
    for value in values {
        if value == previous {
            return true;
        }
        previous = value;
    }
    false
}

#[cfg(test)]
mod activation_properties {
    use super::*;
    use crate::analyzer::semantic::{CancellationToken, SemanticBudget, SemanticRequest};
    use crate::analyzer::{AnalyzerConfig, Language};
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::ValueFlowEventKind;
    use brokk_bifrost_test_macros::hardwon;
    use proptest::prelude::*;

    #[test]
    #[hardwon("#5113: guard plans replicated full source keys in every kill and trigger list")]
    fn source_binding_round_trips_keys_and_rejects_missing_sources() {
        // Materialize once; generated cases only exercise immutable event keys.
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "flow.go",
                "package fixture\nfunc run(value string) string { return value }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("flow.go"),
                &mut SemanticRequest::new(&mut budget, &cancellation),
            )
            .expect("fixture materialization")
            .available_value()
            .cloned()
            .expect("artifact");
        let root = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("run")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("run");
        let entry = root
            .point_handle(root.semantics().entry_point())
            .expect("entry");
        let carrier = ValueFlowCarrier::Port(
            crate::analyzer::semantic::ProcedurePortHandle::parameter(root.clone(), 0)
                .expect("parameter port"),
        );
        let source = |ordinal| {
            ValueFlowSourceSpec::new(
                ValueFlowEventKey::at_point(&entry, ordinal, ValueFlowEventKind::Source)
                    .expect("source key"),
                entry.clone(),
                ValueFlowObservationPhase::BeforeEffects,
                carrier.clone(),
                ProofStatus::Proven,
                EvidenceCompleteness::Complete,
            )
        };
        proptest!(ProptestConfig::with_cases(32), |(
            count in 1u32..65,
            ordinals in prop::collection::vec(0u32..128, 1..33),
        )| {
            let mut sources = ValueFlowSources::from((0..count).rev().map(&source).collect::<Vec<_>>());
            let ids = ordinals.iter().map(|ordinal| ValueFlowSourceId::new(ordinal % count)).collect::<Vec<_>>();
            let list = sources.intern_list(ids.clone());
            let mut repeated = ids.clone(); repeated.reverse(); repeated.extend(ids);
            prop_assert_eq!(list, sources.intern_list(repeated));
            sources.push(source(count).when_sources_reach(list));
            prop_assert!(validate_source_lists(&sources.specs, &[], &sources.lists).is_ok());
            let mut expected = ordinals.iter().map(|ordinal| source(count - 1 - ordinal % count).key().clone()).collect::<Vec<_>>();
            expected.sort_unstable(); expected.dedup();
            let mut restored = sources.lists.get(list).iter().map(|id| sources.specs[id.index()].key().clone()).collect::<Vec<_>>();
            restored.sort_unstable();
            prop_assert_eq!(restored, expected);
            let mut reordered = ValueFlowSources::from(sources.specs.iter().rev().cloned().collect::<Vec<_>>());
            // A different list-allocation order must not alter input identity.
            reordered.intern_list(Vec::new());
            let reordered_triggers = sources.lists.get(list).iter().map(|id|
                reordered.id_for_key(sources.specs[id.index()].key()).expect("source key is retained")
            ).collect();
            let reordered_list = reordered.intern_list(reordered_triggers);
            reordered.specs[0] = reordered.specs[0].clone().when_sources_reach(reordered_list);
            let first = ValueFlowPlan::try_new(root.clone(), Vec::new(), Vec::new(), sources.clone(), Vec::new()).expect("conditional plan");
            let second = ValueFlowPlan::try_new(root.clone(), Vec::new(), Vec::new(), reordered, Vec::new()).expect("reordered conditional plan");
            prop_assert!(first.has_same_inputs(&second));
            prop_assert_ne!(&first, &second);
            let hash = |plan: &ValueFlowPlan| {
                let mut state = std::collections::hash_map::DefaultHasher::new();
                plan.hash(&mut state);
                std::hash::Hasher::finish(&state)
            };
            prop_assert_eq!(hash(&first), hash(&second));
            let invalid = sources.intern_list(vec![ValueFlowSourceId::new(count + 1)]);
            sources.specs[count as usize] = source(count).when_sources_reach(invalid);
            prop_assert!(matches!(validate_source_lists(&sources.specs, &[], &sources.lists), Err(ValueFlowPlanError::InvalidSourceActivation)));
            sources.specs[count as usize] = source(count).when_sources_reach(list);
            let kill = ValueFlowEdgeKillSpec {
                point: entry.clone(), target: entry.id(), kind: ControlEdgeKind::Normal,
                carrier: carrier.clone(), sources: invalid, labels: None,
            };
            prop_assert!(matches!(validate_source_lists(&sources.specs, &[kill], &sources.lists), Err(ValueFlowPlanError::InvalidEdgeKill)));

        });
    }
}

#[cfg(test)]
#[path = "constructor_boundaries.rs"]
mod constructor_boundaries;
