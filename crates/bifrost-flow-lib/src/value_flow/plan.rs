use std::{cmp::Ordering, hash::Hash, mem::size_of_val, sync::Arc};

use crate::taint::TaintClassSet;

use brokk_bifrost_flow_api::ordering::{
    compare_call_sites as compare_calls, compare_points, compare_procedures,
};

use crate::dataflow::{
    CuratedCallModel, CuratedCallModelFingerprint, ExternalSemanticSummarySet,
    ExternalSummaryCallSlot, ExternalSummarySetFingerprint, MAX_SUMMARY_BOUNDARY_BINDINGS,
    SemanticInputStatus, SemanticProcedureSummary, SummaryBoundary, SummaryBoundaryKind,
    SummaryDataflowResult, SummaryEffect, SummaryEffectKey, SummaryEvidence, SummaryExitKind,
    SummaryOrigin, SummaryPort, SummaryTransfer, SummaryWitness, SummaryWitnessStepKind,
    UnmodeledCallBehavior,
};
use crate::flow_state::procedure_public_digest;
use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::ProcedureFeasibility;
use brokk_bifrost_analysis::analyzer::semantic::ids::{
    push_declaration_shape, push_evidence_completeness, push_proof_status,
};
use brokk_bifrost_analysis::analyzer::semantic::partial_flow::rules::{
    is_same_event_supplement, joins_same_event_alternatives, same_event_rule,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractLocation, AbstractObject, AccessPath, AccessPathRoot, AccessPathTail, AccessSelector,
    CallArgumentEndpoint, CallBinding, CallBindingPort, CallBindingPortIncomplete, CallBindings,
    CallSiteHandle, CallSiteId, CallStorageRelationIndex, CallStorageSharing, CallWrittenMember,
    CallableTarget, CallableTargetResolution, CandidateCoverage, ControlEdgeKind,
    DeclarationLocator, DeclarationSegmentKind, DispatchBoundary, DispatchBoundaryKind,
    DurableProcedureKey, EvidenceCompleteness, IcfgEdgeKind, IndexSelector, LengthDelimitedDigest,
    LogicalGapHandle, MemoryLocationKind, ObjectCardinality, OracleCallContext, OracleLimits,
    ProcedureHandle, ProcedurePortHandle, ProcedurePortKind, ProgramPointHandle, ProgramPointId,
    ProofStatus, SemanticArtifact, SemanticArtifactKey, SemanticCapability, SemanticEffect,
    SemanticGapId, SemanticGapImpact, SemanticGapKind, SemanticGapSubject, SemanticLocator,
    SemanticValueKind, StableDigest, ValueFlowEndpoint, ValueFlowKind, ValueFlowRelationKind,
    ValueFlowSnapshot, ValueTransfer, argument_shares_storage_with_formal,
    direct_formal_store_fields,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};

use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::{
    GapOpenness, classify_gap_openness,
};
use brokk_bifrost_analysis::analyzer::semantic::{FieldMatch, partial_flow::CallerMemberIndex};

use super::model::push_summary_identity;
use super::{
    ValueFlowCarrier, ValueFlowCarrierId, ValueFlowCarrierKey, ValueFlowEventKey,
    ValueFlowObservationPhase, ValueFlowSinkId, ValueFlowSinkSpec, ValueFlowSourceId,
    ValueFlowSourceListId, ValueFlowSourceLists, ValueFlowSourceSpec, ValueFlowSources,
};

pub use brokk_bifrost_flow_api::value_flow::plan::{
    AuthoredArmClosure, CallerContentLocation, CallerContentLocations, MAX_VALUE_FLOW_CARRIERS,
    MAX_VALUE_FLOW_RELATIONS, MAX_VALUE_FLOW_SINKS, MAX_VALUE_FLOW_SOURCES, SummaryCallActual,
    SummaryCallBinding, ValueFlowCompositionExclusion, ValueFlowCuratedCallModel,
    ValueFlowEdgeKillSpec, ValueFlowIncompleteCause, ValueFlowInput, ValueFlowLocalRuleSpec,
    ValueFlowPlanError, ValueFlowPlanLimits, ValueFlowReturnedCallable,
    ValueFlowSummaryLocationBinding, actual_argument_index_for_formal,
};

const FALLBACK_COMPONENT_SUMMARY_IDENTITY: &[u8] =
    b"bifrost-value-flow-fallback-component-summary-identity-v1";

/// A closed operation certifies an unresolved content-only call, but does not
/// identify a concrete callable. A selected body or named external target
/// therefore needs independent identity evidence before it can be replaced.
pub use brokk_bifrost_analysis::analyzer::semantic::icfg::closed_call_arms_admissible;

/// Inputs the Python model matcher uses for a selected target, retained as a
/// compact digest so a new target with the same locator cannot reuse an older
/// actual-to-formal or activation decision.
fn closed_call_target_shape_key(boundary: &DispatchBoundary) -> Option<StableDigest> {
    boundary
        .unmaterialized_external_target()
        .map(|target| target.closed_call_applicability_identity())
}

/// Return the contiguous range for the primary call-site sort key. The rows
/// are sorted by `compare_calls(owner, call)`, then boundary kind,
/// incompatibility, and target shape; callers still check `owner == call`
/// because the comparator may equate handles from different artifact arenas.
fn closed_call_boundary_range(
    boundaries: &[(
        CallSiteHandle,
        DispatchBoundaryKind,
        bool,
        Option<StableDigest>,
    )],
    call: &CallSiteHandle,
) -> std::ops::Range<usize> {
    let start = boundaries.partition_point(|entry| compare_calls(&entry.0, call) == Ordering::Less);
    let end =
        boundaries.partition_point(|entry| compare_calls(&entry.0, call) != Ordering::Greater);
    start..end
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct BoundValueFlowEdgeKill {
    pub call_to_return: bool,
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct LocalFlowRule {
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
#[doc(hidden)]
pub struct LocalRuleView {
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
#[doc(hidden)]
pub enum CallFlowRuleKind {
    Call,
    NormalReturn,
    ExceptionalReturn,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ValueFlowLocalSummaryRule {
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
#[doc(hidden)]
pub struct ValueFlowCallSummaryRule {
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
#[doc(hidden)]
pub struct ValueFlowCuratedModelSummaryRule {
    call: CallSiteId,
    model: CuratedCallModelFingerprint,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ValueFlowFallbackSummaryRule {
    call: CallSiteId,
    inputs: Box<[ValueFlowCarrierKey]>,
    reachable_components: Box<[StableDigest]>,
    normal_output: Option<ValueFlowCarrierKey>,
    exceptional_output: Option<ValueFlowCarrierKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ValueFlowLocationBindingSummaryRule {
    call: CallSiteId,
    port: SummaryPort,
    carrier: Option<ValueFlowCarrierKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ValueFlowEdgeKillSummaryRule {
    call_to_return: bool,
    point: ProgramPointId,
    target: ProgramPointId,
    kind: ControlEdgeKind,
    carrier: ValueFlowCarrierKey,
    sources: Box<[ValueFlowEventKey]>,
    labels: Option<TaintClassSet>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ValueFlowConditionalSourceSummaryRule {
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
#[doc(hidden)]
pub struct ValueFlowCarrierSummaryIdentity {
    unmodeled_call_behavior: UnmodeledCallBehavior,
    external_summaries: Box<[ExternalSummarySetFingerprint]>,
    /// Each global an unmodeled call reads, and whether it can also write it.
    fallback_globals: Box<[(ValueFlowCarrierKey, bool)]>,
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
#[doc(hidden)]
pub struct ValueFlowSourceBehaviorIdentity {
    conditional_sources: Box<[ValueFlowConditionalSourceSummaryRule]>,
    edge_kills: Box<[ValueFlowEdgeKillSummaryRule]>,
}

impl ValueFlowSourceBehaviorIdentity {
    #[doc(hidden)]
    pub fn work_units(&self) -> usize {
        1usize
            .saturating_add(self.conditional_sources.len())
            .saturating_add(self.edge_kills.len())
    }

    #[doc(hidden)]
    pub fn fingerprint(
        &self,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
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
            if kill.call_to_return {
                digest.push(b"call_to_return");
            }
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
    #[doc(hidden)]
    pub fn has_source_selective_edge_kills(&self) -> bool {
        !self.edge_kills.is_empty() || !self.conditional_sources.is_empty()
    }
    #[doc(hidden)]
    pub fn procedure_local_fingerprint(
        &self,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    ) -> StableDigest {
        self.fingerprint_with(procedure, None)
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fallback_component_reference_count(&self) -> usize {
        self.fallback_rules.iter().fold(0usize, |total, rule| {
            total.saturating_add(rule.reachable_components.len())
        })
    }

    /// Procedure-local carrier identity with entry-parametric source events
    /// removed from edge-kill membership. Sources declared by this procedure
    /// or a transitive callee remain exact internal transfer semantics.
    #[doc(hidden)]
    pub fn procedure_closure_fingerprint(
        &self,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        internal_source_owners: &HashMap<
            ValueFlowEventKey,
            brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        >,
    ) -> StableDigest {
        self.fingerprint_with(procedure, Some(internal_source_owners))
    }

    #[doc(hidden)]
    pub fn edge_kill_sources(&self) -> impl Iterator<Item = &ValueFlowEventKey> {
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
    #[doc(hidden)]
    pub fn source_behavior_identity(&self) -> ValueFlowSourceBehaviorIdentity {
        ValueFlowSourceBehaviorIdentity {
            conditional_sources: self.conditional_sources.clone(),
            edge_kills: self.edge_kills.clone(),
        }
    }

    fn fingerprint_with(
        &self,
        procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
        internal_source_owners: Option<
            &HashMap<
                ValueFlowEventKey,
                brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
            >,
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
        for (carrier, writable) in &self.fallback_globals {
            push_summary_carrier(&mut digest, carrier, Some(procedure));
            push_summary_bool(&mut digest, *writable);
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
            bool,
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
            if let Some((point, target, kind, call_to_return, carrier, labels, retained)) =
                normalized_kills.last_mut()
                && *point == kill.point
                && *target == kill.target
                && *kind == kill.kind
                && *call_to_return == kill.call_to_return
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
                    kill.call_to_return,
                    &kill.carrier,
                    kill.labels.as_ref(),
                    sources,
                ));
            }
        }
        push_summary_len(&mut digest, normalized_kills.len());
        for (point, target, kind, call_to_return, carrier, labels, sources) in normalized_kills {
            digest.push(b"edge_kill");
            digest.push(&point.get().to_le_bytes());
            digest.push(&target.get().to_le_bytes());
            digest.push(kind.label().as_bytes());
            if call_to_return {
                digest.push(b"call_to_return");
            }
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

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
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
                    .map(|(carrier, _)| carrier.retained_bytes())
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
    procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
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
    procedure: Option<&brokk_bifrost_analysis::analyzer::semantic::SemanticLocator>,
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
    procedure: Option<&brokk_bifrost_analysis::analyzer::semantic::SemanticLocator>,
) {
    push_summary_identity(digest, carrier, procedure);
}

fn push_summary_event(
    digest: &mut LengthDelimitedDigest,
    event: &ValueFlowEventKey,
    procedure: Option<&brokk_bifrost_analysis::analyzer::semantic::SemanticLocator>,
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
    use brokk_bifrost_analysis::analyzer::semantic::{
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

pub(crate) fn push_summary_port(digest: &mut LengthDelimitedDigest, port: &SummaryPort) {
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
    let infeasible = ProcedureFeasibility::new(procedure.semantics());
    if snapshot.member_receivers().iter().any(|receiver| {
        !receiver.selection_is_complete()
            && procedure
                .semantics()
                .call_site(receiver.call().id())
                .is_some_and(|call| !infeasible.is_dead(call.point))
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
    if brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::value_flow_capabilities_are_open(procedure) {
        blocked = Some(None);
    }
    let abort_user_code =
        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::abort_paths_run_user_code(
            procedure.semantics(),
        );
    let relevant_value_gaps = relevant_value_gap_carriers(snapshot, sources, sinks);
    let no_dependencies = HashSet::default();
    let requested_dependencies = if procedure.semantics().gaps().iter().any(|gap| {
        gap.discharge
            == brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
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
    gap: &brokk_bifrost_analysis::analyzer::semantic::SemanticGap,
    bindings: &[ValueFlowInput<CallBindings>],
    snapshots: &'snapshot [ValueFlowInput<ValueFlowSnapshot>],
    limits: ValueFlowPlanLimits,
    caller_origins: &mut CallerOriginIndexes<'snapshot>,
) -> bool {
    if gap.discharge
        != brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::CanonicalIndexIdentity
    {
        return false;
    }
    let brokk_bifrost_analysis::analyzer::semantic::SemanticGapSubject::MemoryLocation(location) =
        gap.subject
    else {
        return false;
    };
    let Some(brokk_bifrost_analysis::analyzer::semantic::MemoryLocationKind::Index {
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
        if let Some(brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Parameter {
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
    let path_limits = call_location_oracle_limits(limits.max_access_path());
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
                    limits.max_carriers(),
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
#[doc(hidden)]
pub fn snapshot_has_unknown_memory_dependency(
    snapshot: &ValueFlowSnapshot,
    dependencies: &HashSet<ValueFlowCarrier>,
) -> bool {
    if dependencies.is_empty() {
        return false;
    }
    let ownership = brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(
        snapshot.procedure(),
    );
    let semantics = snapshot.procedure().semantics();
    let affected =
        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::memory_interference_successors(semantics);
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

#[doc(hidden)]
pub fn snapshot_data_dependencies(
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
    gap: &brokk_bifrost_analysis::analyzer::semantic::SemanticGap,
    relevant: &HashSet<ValueFlowCarrier>,
) -> bool {
    if gap.discharge
        != brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
    {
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
    gap: &brokk_bifrost_analysis::analyzer::semantic::SemanticGap,
    relevant: &HashSet<ValueFlowCarrier>,
) -> bool {
    if gap.capability != brokk_bifrost_analysis::analyzer::semantic::SemanticCapability::Calls {
        return false;
    }
    let SemanticGapSubject::Value(value) = gap.subject else {
        return false;
    };
    let Some(value) = snapshot.procedure().value_handle(value) else {
        debug_assert!(false, "validated gap subject must name a live value");
        return false;
    };
    if gap.discharge
        == brokk_bifrost_analysis::analyzer::semantic::SemanticGapDischarge::DataDependency
    {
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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct CallFlowRule {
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
#[doc(hidden)]
pub struct CallerOrigin {
    #[doc(hidden)]
    pub location: AbstractLocation,
    #[doc(hidden)]
    pub proof: ProofStatus,
    #[doc(hidden)]
    pub completeness: EvidenceCompleteness,
}

#[derive(Debug, Default)]
#[doc(hidden)]
pub struct CallerOriginSearch {
    #[doc(hidden)]
    pub origins: Vec<CallerOrigin>,
    #[doc(hidden)]
    pub incomplete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct CallFallbackProfile {
    call: CallSiteHandle,
    inputs: Box<[ValueFlowCarrierId]>,
    reachable_components: Box<[usize]>,
    normal_output: Option<ValueFlowCarrierId>,
    exceptional_output: Option<ValueFlowCarrierId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct BoundaryTransferApplication {
    pub modeled: bool,
    pub complete: bool,
    pub abstained: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct BoundBoundaryTransfer {
    pub target: ValueFlowCarrierId,
    /// Logical output of an authored or curated summary transfer. Fallback
    /// and closed-cell transfers do not represent a general port write.
    pub output_port: Option<SummaryPort>,
    /// Policy port for a call-owned cell, whose physical carrier is a slot.
    /// Ordinary summary transfers use their actual carriers directly.
    pub policy_input: Option<ValueFlowCarrierId>,
    pub policy_output: Option<ValueFlowCarrierId>,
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

/// A logical modeled write reachable from one call input. This is a binding
/// candidate; it does not assert that caller storage write-back is missing.
#[derive(Debug, Clone)]
pub struct BoundModeledWriteCandidate {
    pub call: CallSiteHandle,
    pub input: ValueFlowCarrierId,
    pub transfer: BoundBoundaryTransfer,
    pub writeback_proven: bool,
    pub kind: IcfgEdgeKind,
}

/// Query-local prefix index for the projected carriers read by modeled calls.
/// One plan-wide pass replaces a carrier inventory scan for each transfer.
struct WriteProjectionIndex {
    prefixes: HashMap<
        (
            AccessPathRoot,
            Vec<brokk_bifrost_analysis::analyzer::semantic::partial_flow::HeapSelector>,
        ),
        Vec<ValueFlowCarrierId>,
    >,
}

impl WriteProjectionIndex {
    fn new(plan: &ValueFlowPlan) -> Self {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors;
        let mut prefixes: HashMap<_, Vec<_>> = HashMap::default();
        for (index, carrier) in plan.backbone.carriers.iter().enumerate() {
            let Ok(location) =
                carrier_location(carrier, ValueFlowPlanLimits::default().max_access_path())
            else {
                continue;
            };
            if !location.path().is_exact() {
                continue;
            }
            let selectors = heap_selectors(location.path().selectors());
            let id = ValueFlowCarrierId::try_from_index(index).expect("retained carriers fit u32");
            for end in 0..=selectors.len() {
                prefixes
                    .entry((location.path().root().clone(), selectors[..end].to_vec()))
                    .or_default()
                    .push(id);
            }
        }
        Self { prefixes }
    }

    fn descendants(&self, carrier: &ValueFlowCarrier) -> &[ValueFlowCarrierId] {
        use brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors;
        let Ok(location) =
            carrier_location(carrier, ValueFlowPlanLimits::default().max_access_path())
        else {
            return &[];
        };
        if !location.path().is_exact() {
            return &[];
        }
        self.prefixes
            .get(&(
                location.path().root().clone(),
                heap_selectors(location.path().selectors()).into_vec(),
            ))
            .map_or(&[], Vec::as_slice)
    }
}

type ModeledTransferGraph<'a> = Vec<(ValueFlowCarrierId, ValueFlowCarrierId, &'a SummaryTransfer)>;

/// Source adjacency used to compose only the transfers reached from one
/// call input. Projected siblings do not rescan each other's edges.
struct IndexedModeledGraph<'a> {
    edges: ModeledTransferGraph<'a>,
    by_source: HashMap<ValueFlowCarrierId, Vec<usize>>,
}

impl<'a> IndexedModeledGraph<'a> {
    fn new(edges: ModeledTransferGraph<'a>) -> Self {
        let mut by_source: HashMap<_, Vec<_>> = HashMap::default();
        for (index, (source, _, _)) in edges.iter().enumerate() {
            by_source.entry(*source).or_default().push(index);
        }
        Self { edges, by_source }
    }

    fn visit(
        &self,
        effects: &[SummaryEffect],
        input: ValueFlowCarrierId,
        binding: SummaryCallBinding<'_>,
        mut visitor: impl FnMut(BoundBoundaryTransfer) -> bool,
    ) {
        let mut reached: HashMap<ValueFlowCarrierId, Vec<Box<str>>> = HashMap::default();
        reached.insert(input, Vec::new());
        let mut pending = std::collections::VecDeque::from([input]);
        while let Some(source) = pending.pop_front() {
            let labels = reached[&source].clone();
            for &index in self.by_source.get(&source).into_iter().flatten() {
                let (_, target, transfer) = &self.edges[index];
                let mut candidate = labels.clone();
                candidate.extend(
                    sanitize_removed_labels(effects, transfer.input(), transfer.exit().port())
                        .iter()
                        .cloned(),
                );
                candidate.sort_unstable();
                candidate.dedup();
                match reached.entry(*target) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(candidate);
                        pending.push_back(*target);
                    }
                    std::collections::hash_map::Entry::Occupied(mut entry) => {
                        let previous_len = entry.get().len();
                        entry
                            .get_mut()
                            .retain(|label| candidate.binary_search(label).is_ok());
                        if entry.get().len() != previous_len {
                            pending.push_back(*target);
                        }
                    }
                }
            }
        }
        let mut reachable_edges = reached
            .keys()
            .flat_map(|source| self.by_source.get(source).into_iter().flatten().copied())
            .collect::<Vec<_>>();
        reachable_edges.sort_unstable();
        for index in reachable_edges {
            let (source, target, transfer) = &self.edges[index];
            let mut removed_labels = reached[source].clone();
            removed_labels.extend(
                sanitize_removed_labels(effects, transfer.input(), transfer.exit().port())
                    .iter()
                    .cloned(),
            );
            removed_labels.sort_unstable();
            removed_labels.dedup();
            if !visitor(BoundBoundaryTransfer {
                target: *target,
                output_port: Some(transfer.exit().port().clone()),
                policy_input: None,
                policy_output: None,
                model_fingerprint: None,
                proven_complete: binding
                    .transfer_is_proven(summary_evidence_is_proven_complete(transfer.evidence())),
                authored_complete: false,
                removed_labels,
            }) {
                break;
            }
        }
    }
}

/// Reverse local-flow index used while assembling write-gap observers. It is
/// built once per candidate batch rather than scanning the plan per fact.
struct WritebackProofIndex<'a> {
    plan: &'a ValueFlowPlan,
    incoming: HashMap<ValueFlowCarrierId, Vec<&'a LocalFlowRule>>,
}

impl<'a> WritebackProofIndex<'a> {
    fn new(plan: &'a ValueFlowPlan) -> Self {
        let mut incoming: HashMap<ValueFlowCarrierId, Vec<&LocalFlowRule>> = HashMap::default();
        for rule in plan.backbone.local_rules.iter() {
            incoming.entry(rule.target).or_default().push(rule);
        }
        Self { plan, incoming }
    }

    fn proven(
        &self,
        call: &CallSiteHandle,
        target: ValueFlowCarrierId,
        port: &SummaryPort,
        kind: IcfgEdgeKind,
    ) -> bool {
        if port.projection().is_some() {
            return false;
        }
        if matches!(kind, IcfgEdgeKind::CallToNormalContinuation)
            && matches!(port, SummaryPort::Receiver)
            && self.plan.is_collection_cell_call(call)
        {
            return true;
        }
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            return false;
        };
        let brokk_bifrost_analysis::analyzer::semantic::ControlContinuation::Target(continuation) =
            (match kind {
                IcfgEdgeKind::CallToNormalContinuation => row.normal_continuation,
                IcfgEdgeKind::CallToExceptionalContinuation => row.exceptional_continuation,
                _ => return false,
            })
        else {
            return false;
        };
        let Some(point) = call.procedure().point_handle(continuation) else {
            return false;
        };
        let mut origins = Vec::new();
        for read in self.incoming.get(&target).into_iter().flatten() {
            if read.point.procedure() != call.procedure()
                || read.policy_local
                || !matches!(read.proof, ProofStatus::Proven)
                || !matches!(read.completeness, EvidenceCompleteness::Complete)
            {
                continue;
            }
            let is_binding = match self.plan.backbone.carriers.get(read.source.index()) {
                Some(ValueFlowCarrier::Value(value)) => {
                    value.procedure() == call.procedure()
                        && value
                            .procedure()
                            .semantics()
                            .value(value.id())
                            .is_some_and(|row| matches!(row.kind, SemanticValueKind::Local))
                }
                Some(ValueFlowCarrier::Port(port)) => {
                    port.procedure() == call.procedure()
                        && matches!(
                            port.kind(),
                            ProcedurePortKind::Parameter { .. } | ProcedurePortKind::Receiver
                        )
                }
                _ => false,
            };
            if is_binding
                && self.plan.local_rules_at(&point).any(|write| {
                    write.source == target
                        && write.target == read.source
                        && !write.policy_local
                        && matches!(write.proof, ProofStatus::Proven)
                        && matches!(write.completeness, EvidenceCompleteness::Complete)
                })
            {
                origins.push(read.source);
            }
        }
        origins.sort_unstable();
        origins.dedup();
        let [origin] = origins.as_slice() else {
            return false;
        };
        // An alternative producer of the actual makes its read origin
        // ambiguous even when one producer happens to have a reverse edge.
        if self
            .incoming
            .get(&target)
            .into_iter()
            .flatten()
            .any(|read| {
                read.point.procedure() == call.procedure()
                    && (read.source != *origin
                        || read.policy_local
                        || !matches!(read.proof, ProofStatus::Proven)
                        || !matches!(read.completeness, EvidenceCompleteness::Complete))
            })
        {
            return false;
        }
        self.formal_origins_returned(call.procedure(), *origin)
    }

    fn formal_origins_returned(
        &self,
        procedure: &ProcedureHandle,
        origin: ValueFlowCarrierId,
    ) -> bool {
        const MAX_COPY_ORIGINS: usize = 256;
        let mut pending = vec![origin];
        let mut seen = HashSet::default();
        while let Some(current) = pending.pop() {
            if !seen.insert(current) {
                continue;
            }
            if seen.len() > MAX_COPY_ORIGINS {
                return false;
            }
            if let Some(ValueFlowCarrier::Port(port)) =
                self.plan.backbone.carriers.get(current.index())
                && port.procedure() == procedure
                && matches!(
                    port.kind(),
                    ProcedurePortKind::Parameter { .. } | ProcedurePortKind::Receiver
                )
            {
                // A normal return to a call result is not evidence that the
                // formal is returned to the caller's actual storage. Until
                // the exact return mapping is certified, fail closed.
                return false;
            }
            for rule in self.incoming.get(&current).into_iter().flatten() {
                if rule.point.procedure() != procedure {
                    continue;
                }
                if rule.policy_local
                    || !matches!(rule.proof, ProofStatus::Proven)
                    || !matches!(rule.completeness, EvidenceCompleteness::Complete)
                {
                    return false;
                }
                if matches!(
                    rule.kind,
                    ValueFlowRelationKind::MemoryLoad
                        | ValueFlowRelationKind::MemoryStore
                        | ValueFlowRelationKind::ContainerCollapse
                ) {
                    return false;
                }
                if rule
                    .transfer
                    .is_some_and(|transfer| !transfer.preserves_member_contents())
                {
                    return false;
                }
                pending.push(rule.source);
            }
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BoundSummaryLocationBinding {
    call: CallSiteHandle,
    port: SummaryPort,
    // None explicitly keeps an unproven receiver storage port unbound.
    carrier: Option<ValueFlowCarrierId>,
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
#[cfg(not(any(test, feature = "test-support")))]
enum SnapshotDiscovery {
    Complete,
    Refinable {
        calls: Box<[CallSiteHandle]>,
    },
    Incomplete {
        gap: Option<(LogicalGapHandle, SemanticCapability)>,
    },
}
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub enum SnapshotDiscovery {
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
        brokk_bifrost_analysis::analyzer::semantic::ProcedureId,
        brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation,
    ),
    bool,
>;

#[cfg(not(any(test, feature = "test-support")))]
#[derive(Debug)]
struct SnapshotCompletenessIndex {
    by_artifact: HashMap<SemanticArtifactKey, SnapshotProcedureCompleteness>,
    #[cfg(any(test, feature = "test-support"))]
    construction_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    owned_artifact_keys: usize,
    #[cfg(any(test, feature = "test-support"))]
    lookups: std::sync::atomic::AtomicUsize,
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug)]
pub struct SnapshotCompletenessIndex {
    pub by_artifact: HashMap<SemanticArtifactKey, SnapshotProcedureCompleteness>,
    #[cfg(any(test, feature = "test-support"))]
    pub construction_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    pub owned_artifact_keys: usize,
    #[cfg(any(test, feature = "test-support"))]
    lookups: std::sync::atomic::AtomicUsize,
}

impl Clone for SnapshotCompletenessIndex {
    fn clone(&self) -> Self {
        Self {
            by_artifact: self.by_artifact.clone(),
            #[cfg(any(test, feature = "test-support"))]
            construction_visits: self.construction_visits,
            #[cfg(any(test, feature = "test-support"))]
            owned_artifact_keys: self.owned_artifact_keys,
            #[cfg(any(test, feature = "test-support"))]
            lookups: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl SnapshotCompletenessIndex {
    pub fn new(procedures: &[ProcedureHandle], discoveries: &[SnapshotDiscovery]) -> Self {
        assert_eq!(
            procedures.len(),
            discoveries.len(),
            "snapshot quality alignment"
        );
        let mut by_artifact: HashMap<_, SnapshotProcedureCompleteness> = HashMap::default();
        #[cfg(any(test, feature = "test-support"))]
        let mut construction_visits = 0;
        #[cfg(any(test, feature = "test-support"))]
        let mut owned_artifact_keys = 0;
        for (procedure, discovery) in procedures.iter().zip(discoveries) {
            #[cfg(any(test, feature = "test-support"))]
            {
                construction_visits += 1;
            }
            let artifact = procedure.artifact().key();
            if !by_artifact.contains_key(artifact) {
                #[cfg(any(test, feature = "test-support"))]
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
            #[cfg(any(test, feature = "test-support"))]
            construction_visits,
            #[cfg(any(test, feature = "test-support"))]
            owned_artifact_keys,
            #[cfg(any(test, feature = "test-support"))]
            lookups: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub fn is_complete(&self, procedure: &ProcedureHandle) -> bool {
        self.is_complete_key(
            procedure.artifact().key(),
            procedure.id(),
            procedure.interpretation(),
        )
    }

    pub fn is_complete_key(
        &self,
        artifact: &SemanticArtifactKey,
        procedure: brokk_bifrost_analysis::analyzer::semantic::ProcedureId,
        interpretation: brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation,
    ) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        self.lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.by_artifact
            .get(artifact)
            .and_then(|procedures| procedures.get(&(procedure, interpretation)))
            .copied()
            .unwrap_or(false)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn lookup_count(&self) -> usize {
        self.lookups.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn retained_heap_bytes(&self) -> usize {
        brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<(
            SemanticArtifactKey,
            SnapshotProcedureCompleteness,
        )>(self.by_artifact.capacity())
        .saturating_add(
            self.by_artifact
                .iter()
                .map(|(artifact, procedures)| {
                    brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<(
                        (
                            brokk_bifrost_analysis::analyzer::semantic::ProcedureId,
                            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation,
                        ),
                        bool,
                    )>(procedures.capacity())
                    .saturating_add(artifact.path().as_str().len())
                    .saturating_add(artifact.adapter().name().len())
                })
                .fold(0usize, usize::saturating_add),
        )
    }

    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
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
#[cfg(not(any(test, feature = "test-support")))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct CallBindingTargets {
    positions: Box<[usize]>,
    complete: bool,
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallBindingTargets {
    pub positions: Box<[usize]>,
    pub complete: bool,
}

#[cfg(not(any(test, feature = "test-support")))]
#[derive(Debug)]
struct CallBindingIndex {
    by_call: HashMap<CallSiteHandle, CallBindingTargets>,
    #[cfg(any(test, feature = "test-support"))]
    construction_pair_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    construction_ledger_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    target_examinations: std::sync::atomic::AtomicUsize,
}
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Debug)]
pub struct CallBindingIndex {
    pub by_call: HashMap<CallSiteHandle, CallBindingTargets>,
    #[cfg(any(test, feature = "test-support"))]
    pub construction_pair_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    pub construction_ledger_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    target_examinations: std::sync::atomic::AtomicUsize,
}

impl Clone for CallBindingIndex {
    fn clone(&self) -> Self {
        Self {
            by_call: self.by_call.clone(),
            #[cfg(any(test, feature = "test-support"))]
            construction_pair_visits: self.construction_pair_visits,
            #[cfg(any(test, feature = "test-support"))]
            construction_ledger_visits: self.construction_ledger_visits,
            #[cfg(any(test, feature = "test-support"))]
            target_examinations: std::sync::atomic::AtomicUsize::new(0),
        }
    }
}

impl CallBindingIndex {
    pub fn new(pairs: &[(CallSiteHandle, ProcedureHandle)], incomplete: &[CallSiteHandle]) -> Self {
        let mut calls: HashMap<CallSiteHandle, (Vec<usize>, bool)> = HashMap::default();
        #[cfg(any(test, feature = "test-support"))]
        let mut construction_pair_visits = 0;
        #[cfg(any(test, feature = "test-support"))]
        let mut construction_ledger_visits = 0;
        for (position, (call, _)) in pairs.iter().enumerate() {
            #[cfg(any(test, feature = "test-support"))]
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
            #[cfg(any(test, feature = "test-support"))]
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
            #[cfg(any(test, feature = "test-support"))]
            construction_pair_visits,
            #[cfg(any(test, feature = "test-support"))]
            construction_ledger_visits,
            #[cfg(any(test, feature = "test-support"))]
            target_examinations: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn target_examination_count(&self) -> usize {
        self.target_examinations
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn retained_heap_bytes(&self) -> usize {
        brokk_bifrost_analysis::analyzer::semantic::service::retained_hash_table_bytes::<(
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

    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        heap.map(&self.by_call);
        for targets in self.by_call.values() {
            heap.owned_slice(targets.positions.as_ref());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct BoundValueFlowSource {
    pub id: ValueFlowSourceId,
    pub spec: ValueFlowSourceSpec,
    pub carrier: ValueFlowCarrierId,
    pub activation_triggers: Option<ValueFlowSourceListId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct BoundValueFlowSink {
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
        && left.observer_limit == right.observer_limit
        && left.guard_projection_mode == right.guard_projection_mode
        && left.contextual_bindings == right.contextual_bindings
        && left.unmodeled_call_behavior == right.unmodeled_call_behavior
        && left.backbone.external_summaries == right.backbone.external_summaries
        && left.backbone.curated_call_models == right.backbone.curated_call_models
        && left.backbone.call_unwritable_globals == right.backbone.call_unwritable_globals
        && left.backbone.modeled_boundaries == right.backbone.modeled_boundaries
        && left.backbone.closed_call_slots() == right.backbone.closed_call_slots()
        && left.backbone.closed_call_boundaries() == right.backbone.closed_call_boundaries()
        && left.edge_kills.len() == right.edge_kills.len()
        && left.edge_kills.iter().zip(&right.edge_kills).all(|(a, b)| {
            a.point == b.point
                && a.target == b.target
                && a.kind == b.kind
                && a.call_to_return == b.call_to_return
                && a.carrier == b.carrier
                && a.labels == b.labels
                && left.source_list_keys(a.sources) == right.source_list_keys(b.sources)
        })
        && left.backbone.snapshot_procedures == right.backbone.snapshot_procedures
        && left.backbone.binding_pairs == right.backbone.binding_pairs
        && left.backbone.callback_entries == right.backbone.callback_entries
        && left.backbone.incomplete_binding_calls == right.backbone.incomplete_binding_calls
        && left.discovery_status == right.discovery_status
        && left.discovery_complete == right.discovery_complete
        && left.structural_discovery_complete == right.structural_discovery_complete
}

/// An input that has an explicit, process-independent canonical encoding.
/// There is deliberately no blanket implementation for `Hash` or handles.
trait StableDigestInput {
    fn write_stable_input(&self, output: &mut CanonicalInput);
}

#[cfg(not(any(test, feature = "test-support")))]
#[derive(Default, PartialEq, Eq)]
struct CanonicalInput(Vec<u8>);
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
#[derive(Default, PartialEq, Eq)]
pub struct CanonicalInput(Vec<u8>);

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
    certificate: &'a brokk_bifrost_analysis::analyzer::semantic::SelectedPatternEntry,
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
                brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::BeforeEffects => {
                    b"before_effects"
                }
                brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::AfterEffects => {
                    b"after_effects"
                }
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
            observer_limit: _, // Admission bound, not a value-flow transfer.
            guard_projection_mode,
            backbone,
            root,
            unmodeled_call_behavior,
            endpoint_projections: _, // Derived from external_summaries, whose canonical set is hashed below.
            contextual_bindings,
            sources,
            source_key_order, // Stable-key index; semantic source records are emitted canonically below.
            source_index: _,  // Derived observation lookup index.
            source_lists: _, // The referenced event keys, not list allocation IDs, are semantic inputs.
            edge_kills,
            edge_kill_index: _, // Derived edge-kill lookup index.
            discovery_status,
            other_quality: _,
            endpoint_quality: _,
            pruned_sources: _,
            retained_obligations: _, // Quality input, not propagation semantics.
            first_incomplete_cause: _, // Diagnostic provenance, excluded by compatibility equality.
            incomplete_causes: _,    // Run diagnostic provenance, not propagation semantics.
            non_snapshot_discovery_complete: _, // Not compared by propagation compatibility.
            endpoint_discovery_complete: _, // Endpoint-only quality, combined across union members.
            ambiguous_dispatch: _,   // Endpoint-dispatch quality, combined across union members.
            discovery_complete,
            structural_discovery_complete,
            owner: _, // Retention ownership is process-local and not semantic identity.
        } = self.0;
        let ValueFlowPlanBackbone {
            external_summaries,
            curated_call_models,
            modeled_boundaries: _, // Taint observer inventory has separate executable-owner and summary keys.
            carriers: _, // Dense plan storage; referenced propagation carriers are encoded by stable keys.
            carrier_keys, // Dense lookup; emitted only through the stable keys referenced by rules.
            carrier_ids: _,
            interference_shared_carriers: _, // Derived from frozen carrier/procedure inputs.
            local_rules,
            local_rule_point_index: _, // Derived lookup index.
            call_rules,
            call_rule_reverse_index: _, // Derived lookup index.
            fallback_profiles: _,       // Not part of the exact propagation compatibility relation.
            fallback_locations: _,      // Derived fallback lookup state.
            call_unwritable_globals, // Narrows the fallback transfers, and no other input implies it.
            closed_calls: _,
            has_exact_calls: _, // Derived from retained procedure semantics.
            summary_location_bindings,
            sinks: _,       // Ordinary sink observations are demand, not transfer semantics.
            sink_index: _,  // Derived observation lookup index.
            probe_index: _, // Derived from the sinks' activation probes.
            rules_sliced: _, // Execution-slice marker; the propagation relation is the retained rules.
            snapshot_procedures,
            infeasible_points: _, // Derived from the same frozen procedure rows.
            classified_carriers: _, // Quality input, not propagation semantics.
            excluded: _,          // Endpoint quality input, not propagation semantics.
            entered: _,           // Derived from encoded entry inputs.
            binding_pairs,
            callback_entries,
            call_binding_index: _, // Derived from the encoded pairs and incomplete ledger.
            resolved_external_calls,
            collection_cell_calls,
            collection_executed_targets,
            payload_calls,
            payload_projections,
            snapshot_discoveries, // M1 exact per-snapshot domain quality, paired with its procedure below.
            snapshot_completeness: _, // Derived AND-fold of the encoded snapshot domain.
            snapshot_selection_domains,
            incomplete_binding_calls, // Propagation input: controls global call passthrough.
        } = backbone.as_ref();
        let closed_call_slots = backbone.closed_call_slots();
        let closed_call_boundaries = backbone.closed_call_boundaries();
        if *guard_projection_mode != Default::default() {
            output.0.extend_from_slice(b"policy-proved-guards-only\0");
        }

        write_procedure_handle(output, b"root", root);
        output.field(
            b"unmodeled_call_behavior",
            &StableBytes(unmodeled_call_behavior.label().as_bytes()),
        );
        write_external_summary_set(output, external_summaries);
        // Absent for every plan no language proof narrowed, so those keep the
        // identity they had before this input existed.
        if !call_unwritable_globals.is_empty() {
            output.sequence_canonical(
                b"call_unwritable_globals",
                &self.0.call_unwritable_global_keys(),
                |record, key| record.digest(b"carrier", &stable_carrier_digest(key)),
            );
        }
        output.sequence_canonical(
            b"curated_call_models",
            curated_call_models,
            |record, model| {
                write_call_site_handle(record, b"call", model.call());
                record.field(
                    b"model",
                    &StableBytes(model.model().fingerprint().as_bytes()),
                );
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
        output.sequence_canonical(
            b"closed_call_slots",
            closed_call_slots,
            |record, (call, slots)| {
                write_call_site_handle(record, b"call", call);
                match slots {
                    brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Unavailable => {
                        record.field(b"status", &StableBytes(b"unavailable"))
                    }
                    brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::PolicySuppressed { binding_unavailable } => {
                        record.field(b"status", &StableBytes(b"policy-suppressed"));
                        record.bool(b"binding-unavailable", *binding_unavailable);
                    }
                    brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Available(
                        slots,
                    ) => {
                        record.field(b"status", &StableBytes(b"available"));
                        record.sequence_canonical(b"slots", slots, |item, (index, location)| {
                            item.u32(b"index", *index);
                            let key = ValueFlowCarrier::Location(Box::new(location.clone()))
                                .stable_key()
                                .expect("validated slot carrier has a stable identity");
                            item.digest(b"carrier", &stable_carrier_digest(&key));
                        });
                    }
                }
            },
        );
        output.sequence_canonical(
            b"closed_call_boundaries",
            closed_call_boundaries,
            |record, (call, kind, incompatible, target_shape)| {
                write_call_site_handle(record, b"call", call);
                record.field(b"kind", &StableBytes(kind.label().as_bytes()));
                if let Some(locator) = kind.target_locator() {
                    record.digest(b"target", &stable_locator_digest(locator));
                }
                record.bool(b"incompatible", *incompatible);
                if let Some(target_shape) = target_shape {
                    record.digest(b"target-shape", target_shape);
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
            if kill.call_to_return {
                record.bool(b"call_to_return", true);
            }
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
                                        brokk_bifrost_analysis::analyzer::semantic::GapKey::Gap(id) => {
                                            record.field(b"gap_kind", &StableBytes(b"gap"));
                                            record.u32(b"gap_id", id.get());
                                        }
                                        brokk_bifrost_analysis::analyzer::semantic::GapKey::Member(member) => {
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
            b"callback_entries",
            callback_entries,
            |record, (call, callee)| {
                write_call_site_handle(record, b"call", call);
                write_procedure_handle(record, b"callee", callee);
            },
        );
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
        output.sequence_canonical(
            b"collection_executed_targets",
            collection_executed_targets,
            |record, (call, locator, available)| {
                write_call_site_handle(record, b"call", call);
                record.digest(b"target", &stable_locator_digest(locator));
                record.bool(b"available", *available);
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
            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::Base => b"base",
            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::CandidateAlternate => {
                b"candidate_alternate"
            }
            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
                b"executable_alternate"
            }
        });
        digest.push(stable_locator_digest(procedure.semantics().locator()).as_bytes());
        match procedure.interpretation() {
            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::Base => {
                digest.push(b"base_materialization");
            }
            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::CandidateAlternate => {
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
            brokk_bifrost_analysis::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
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
                    brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::MemoryInterferenceOwnership::new(
                        procedure,
                    ),
                )
            });
            *affected && facts.may_modify(location)
        })
        .collect()
}

/// Keep the unmodeled-callback entries a plan can visit: both the call and the
/// closure it may invoke must be mounted procedures of that plan. An entry
/// outside the mount names a procedure the walk never analyzed, and the same
/// filter decides entry for a plan and for policy discovery, so the two cannot
/// disagree about whether a callback was entered.
pub fn mounted_callback_entries<S: std::hash::BuildHasher>(
    callbacks: impl IntoIterator<Item = (CallSiteHandle, ProcedureHandle)>,
    mounted: &std::collections::HashSet<DurableProcedureKey, S>,
) -> Vec<(CallSiteHandle, ProcedureHandle)> {
    callbacks
        .into_iter()
        .filter(|(call, closure)| {
            mounted.contains(&call.procedure().durable_key())
                && mounted.contains(&closure.durable_key())
        })
        .collect()
}

/// The procedures a solve entering `root` is known to enter (#17251): the
/// root and, transitively, every callee of a binding whose call sits in an
/// entered procedure, plus every callback an entered unmodeled call may invoke
/// (#17223). A lexical body nothing invokes enters nothing (#2640), so a call
/// inside it lends no reachability to its callee or that callee's callbacks.
///
/// An endpoint outside this set is not known to be observed by the solve, so
/// its plan reports a procedure-entry cause for it. The solver can also enter
/// an in-mount call target for which discovery could not obtain a binding; a
/// body reached only that way is outside this set as well, so its endpoints
/// fail closed the same way. Input quality and policy delegation use the wider
/// [`possibly_entered_procedures`].
///
/// `callbacks` are the mount-filtered entries from
/// [`mounted_callback_entries`]. `RequireModel` ignores them: with no model
/// for an unmodeled transfer, the solver does not enter its callback body.
pub fn entered_procedures<'a>(
    root: &ProcedureHandle,
    bindings: impl IntoIterator<Item = (&'a CallSiteHandle, &'a ProcedureHandle)>,
    callbacks: &[(CallSiteHandle, ProcedureHandle)],
    behavior: UnmodeledCallBehavior,
) -> HashSet<DurableProcedureKey> {
    procedure_closure(
        std::iter::once(root.durable_key()),
        &procedure_entry_edges(bindings, callbacks, behavior),
    )
}

/// The procedures a solve entering `root` may enter: [`entered_procedures`]
/// seeded with every binding callee as well as the root. The solver follows
/// the provider's call transfers, which can enter an in-mount target for
/// which discovery could not obtain a binding, and from there the bound
/// callees below it, so absence from the root's closure does not prove that
/// the solve never visits a binding callee. Decisions that must not lose a
/// body the solve may visit (whether its input quality opens the plan, and
/// whether a policy plan may delegate its observations) use this set. As
/// before #17251, a mounted lexical body that is no binding's callee stays
/// outside it.
pub fn possibly_entered_procedures<'a>(
    root: &ProcedureHandle,
    bindings: impl IntoIterator<Item = (&'a CallSiteHandle, &'a ProcedureHandle)> + Clone,
    callbacks: &[(CallSiteHandle, ProcedureHandle)],
    behavior: UnmodeledCallBehavior,
) -> HashSet<DurableProcedureKey> {
    procedure_closure(
        std::iter::once(root.durable_key()).chain(
            bindings
                .clone()
                .into_iter()
                .map(|(_, callee)| callee.durable_key()),
        ),
        &procedure_entry_edges(bindings, callbacks, behavior),
    )
}

/// Caller procedure to the procedures its calls may enter: binding callees,
/// and the callbacks of unmodeled calls unless `behavior` requires a model.
fn procedure_entry_edges<'a>(
    bindings: impl IntoIterator<Item = (&'a CallSiteHandle, &'a ProcedureHandle)>,
    callbacks: &[(CallSiteHandle, ProcedureHandle)],
    behavior: UnmodeledCallBehavior,
) -> HashMap<DurableProcedureKey, Vec<DurableProcedureKey>> {
    let mut callees: HashMap<DurableProcedureKey, Vec<DurableProcedureKey>> = HashMap::default();
    for (call, callee) in bindings {
        callees
            .entry(call.procedure().durable_key())
            .or_default()
            .push(callee.durable_key());
    }
    if behavior != UnmodeledCallBehavior::RequireModel {
        for (call, closure) in callbacks {
            callees
                .entry(call.procedure().durable_key())
                .or_default()
                .push(closure.durable_key());
        }
    }
    callees
}

/// Every procedure reachable from `seeds` over `callees`: one iterative
/// worklist, O(V + E).
fn procedure_closure(
    seeds: impl IntoIterator<Item = DurableProcedureKey>,
    callees: &HashMap<DurableProcedureKey, Vec<DurableProcedureKey>>,
) -> HashSet<DurableProcedureKey> {
    let mut reached = HashSet::default();
    let mut pending = seeds.into_iter().collect::<Vec<_>>();
    while let Some(procedure) = pending.pop() {
        if reached.contains(&procedure) {
            continue;
        }
        if let Some(next) = callees.get(&procedure) {
            pending.extend(next.iter().cloned());
        }
        reached.insert(procedure);
    }
    reached
}

/// Immutable, canonical, already-resolved transfer plan for one solver run.
#[derive(Debug, Clone)]
pub struct ValueFlowPlan {
    /// Observer admission bound retained for taint-local observations.
    observer_limit: usize,
    guard_projection_mode:
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::GuardProjectionMode,
    // All immutable carriers, transfers, bindings and selections are shared by
    // source overlays. Overlay construction cannot rebuild or remap them.
    backbone: Arc<ValueFlowPlanBackbone>,
    root: ProcedureHandle,
    unmodeled_call_behavior: UnmodeledCallBehavior,
    // Derived from external_summaries; avoids rescanning every model at each
    // source introduction. Canonical identities already include the set.
    endpoint_projections: bool,
    contextual_bindings: bool,
    sources: Box<[BoundValueFlowSource]>,
    /// Canonical event-key order for external identity lookup; IDs remain insertion-local.
    source_key_order: Box<[ValueFlowSourceId]>,
    /// Derived point/phase lookup; observation identity remains `sources`.
    source_index: ObservationIndex,
    source_lists: Box<[Box<[ValueFlowSourceId]>]>,
    edge_kills: Box<[ValueFlowEdgeKillSpec]>,
    /// Derived dense-ID lookup; canonical identity remains `edge_kills`.
    edge_kill_index: EdgeKillIndex,
    discovery_status: SemanticInputStatus,
    other_quality: OtherQuality,
    endpoint_quality: EndpointQuality,
    pruned_sources: Box<[PrunedSource]>,
    retained_obligations: Box<[RetainedObligation]>,
    first_incomplete_cause: Option<ValueFlowIncompleteCause>,
    /// Run-level diagnostic provenance; never attributed to individual findings.
    incomplete_causes: Box<[ValueFlowIncompleteCause]>,
    non_snapshot_discovery_complete: bool,
    /// Endpoint-only slice of `non_snapshot_discovery_complete`: whether every
    /// source and sink spec is proven, complete, and entered. Binding-input
    /// incompleteness is tracked per call in `incomplete_binding_calls` so a
    /// curated model that claims a call's whole behavior can answer it at
    /// result time.
    endpoint_discovery_complete: bool,
    ambiguous_dispatch: bool,
    discovery_complete: bool,
    structural_discovery_complete: bool,
    owner: Arc<()>,
}

// Endpoint quality can be replaced after the selected observations or models change.
// Other producers update their own quality independently of that refresh.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OtherQuality {
    first: Option<ValueFlowIncompleteCause>,
    late_first: Option<ValueFlowIncompleteCause>,
    causes: Box<[ValueFlowIncompleteCause]>,
    non_snapshot_complete: bool,
    discovery_complete: bool,
    structural_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct EndpointQuality {
    first: Option<ValueFlowIncompleteCause>,
    causes: Box<[ValueFlowIncompleteCause]>,
    complete: bool,
    evidence_complete: bool,
}

impl Default for EndpointQuality {
    fn default() -> Self {
        Self {
            first: None,
            causes: Box::default(),
            complete: true,
            evidence_complete: true,
        }
    }
}

// Retain only the source facts needed to reclassify an observation obligation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PrunedSource {
    key: ValueFlowEventKey,
    point: ProgramPointHandle,
    evidence_complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RetainedObligation {
    point: ProgramPointHandle,
    evidence_complete: bool,
}

fn canonical_pruned_sources(mut sources: Vec<PrunedSource>) -> Box<[PrunedSource]> {
    sources.sort_unstable_by(|a, b| {
        a.key
            .cmp(&b.key)
            .then_with(|| compare_points(&a.point, &b.point))
            .then_with(|| a.evidence_complete.cmp(&b.evidence_complete))
    });
    sources.dedup();
    sources.into_boxed_slice()
}

fn canonical_obligations(mut observations: Vec<RetainedObligation>) -> Box<[RetainedObligation]> {
    observations.sort_unstable_by(|a, b| {
        compare_points(&a.point, &b.point)
            .then_with(|| a.evidence_complete.cmp(&b.evidence_complete))
    });
    observations.dedup();
    observations.into_boxed_slice()
}

// A replacement within the classified roots supersedes records with the same key.
// Multi-plan unions do not admit plans with retained observation obligations.
fn pruned_without_live_sources(
    pruned: &[PrunedSource],
    sources: &[BoundValueFlowSource],
) -> Box<[PrunedSource]> {
    let live = sources
        .iter()
        .map(|source| source.spec.key())
        .collect::<HashSet<_>>();
    pruned
        .iter()
        .filter(|source| !live.contains(&source.key))
        .cloned()
        .collect()
}

// Every durable key owns a cloned artifact key, including its boxed strings.
fn durable_procedure_keys_heap_bytes(keys: &HashSet<DurableProcedureKey>) -> usize {
    keys.iter()
        .map(|(artifact, _, _)| {
            usize::try_from(
                brokk_bifrost_analysis::analyzer::semantic::service::artifact_key_heap_bytes(
                    artifact,
                ),
            )
            .unwrap_or(usize::MAX)
        })
        .fold(0usize, usize::saturating_add)
}

type ClosedCallBoundary = (
    CallSiteHandle,
    DispatchBoundaryKind,
    bool,
    Option<StableDigest>,
);

type ClosedCallSlotBinding = (
    CallSiteHandle,
    brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots,
);

#[derive(Debug, Clone)]
struct ClosedCallPlanData {
    slots: Box<[ClosedCallSlotBinding]>,
    boundaries: Box<[ClosedCallBoundary]>,
    index: HashMap<CallSiteHandle, ClosedSlotLookup>,
}

#[derive(Debug, Clone)]
struct ValueFlowPlanBackbone {
    external_summaries: ExternalSemanticSummarySet,
    curated_call_models: Box<[ValueFlowCuratedCallModel]>,
    /// Exact call-scoped dispatch boundaries captured during plan discovery.
    /// None means summaries were installed without occurrence receipts.
    modeled_boundaries: Option<Box<[(CallSiteHandle, DispatchBoundaryKind)]>>,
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
    /// Derived lookup only; canonical rule identity remains `call_rules`.
    /// This field is intentionally absent from `PartialEq`, `Hash`, and
    /// propagation compatibility; `retained_bytes` still charges its storage.
    call_rule_reverse_index: CallRuleReverseIndex,
    fallback_profiles: Box<[CallFallbackProfile]>,
    fallback_locations: FallbackLocationIndex,
    /// Global locations a language proved no unmodeled call can write. The
    /// fallback index is built without them, so it must be rebuilt with them.
    call_unwritable_globals: HashSet<ValueFlowCarrier>,
    /// Query-local slot bindings, boundary receipts and their derived index.
    /// Ordinary procedures retain no separate allocation.
    closed_calls: Option<Box<ClosedCallPlanData>>,
    has_exact_calls: bool,
    summary_location_bindings: Box<[BoundSummaryLocationBinding]>,
    sinks: Box<[BoundValueFlowSink]>,
    /// Derived point/phase lookup; observation identity remains `sinks`.
    sink_index: ObservationIndex,
    /// Derived: positions in `sinks` of conditional-activation probes only, so
    /// transfers at points with no probe never walk their sink list.
    probe_index: ObservationIndex,
    /// True when `retain_flows_reaching` dropped local rules while keeping the
    /// fallback components, profiles and same-event join flags of the full
    /// rule set. A source refinement recomputes those from the rules it holds,
    /// so such a backbone cannot be shared as is.
    rules_sliced: bool,
    snapshot_procedures: Box<[ProcedureHandle]>,
    /// Derived from the same procedures the plan was built over, so it is
    /// deliberately absent from `PartialEq` and `Hash`: two plans that agree on
    /// their inputs cannot disagree here (#2443 slice 2).
    infeasible_points: ConstantInfeasiblePoints,
    // Roots used by snapshot relevance classification; quality input, not propagation semantics.
    classified_carriers: HashSet<ValueFlowCarrier>,
    excluded: HashSet<DurableProcedureKey>,
    // Derived solely from root, bindings, callbacks, behavior and curated models.
    // Equality and hashing already include those inputs, so omit this cache.
    entered: HashSet<DurableProcedureKey>,
    binding_pairs: Box<[(CallSiteHandle, ProcedureHandle)]>,
    /// Local closures passed to a call with no candidate body, which that
    /// call may invoke (#17223). Sorted. Under `RequireModel` they stay
    /// unentered and no fact crosses their call edges; otherwise each is
    /// entered like a binding callee, without a positional argument binding.
    callback_entries: Box<[(CallSiteHandle, ProcedureHandle)]>,
    /// Functional ordered lookup over binding_pairs and incomplete_binding_calls.
    /// Rebuild when either authoritative input changes; not independent identity.
    call_binding_index: CallBindingIndex,
    resolved_external_calls: Box<[CallSiteHandle]>,
    /// Calls whose snapshot bound a collection contract to container cells
    /// (#10989); their summaries' receiver transfers do not apply at the
    /// normal continuation.
    collection_cell_calls: Box<[CallSiteHandle]>,
    collection_executed_targets: Box<[(CallSiteHandle, SemanticLocator, bool)]>,
    payload_calls: Box<
        [(
            CallSiteHandle,
            brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath,
        )],
    >,
    payload_projections: Box<[(ProcedureHandle, StableDigest)]>,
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
    /// Calls whose `CallBindings` input stayed incomplete. Discovery closes
    /// only when each is answered by a curated model over a fully modeled
    /// result boundary; without a curated model the plan stays exactly as
    /// strict as the combined flag was. Canonical propagation input: these
    /// calls also retain global passthrough instead of replacing it.
    incomplete_binding_calls: Box<[CallSiteHandle]>,
}

#[derive(Debug, Clone)]
struct ClosedSlotLookup {
    slots: Box<[(u32, ValueFlowCarrierId)]>,
    overwritten: Box<[ValueFlowCarrierId]>,
    projected_result_demand: bool,
}

fn build_closed_slot_index(
    bindings: &[(
        CallSiteHandle,
        brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots,
    )],
    carriers: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
    all_carriers: &[ValueFlowCarrier],
    components: &[usize],
    previous: Option<&HashMap<CallSiteHandle, ClosedSlotLookup>>,
) -> HashMap<CallSiteHandle, ClosedSlotLookup> {
    use brokk_bifrost_analysis::analyzer::semantic::{
        CallContinuationKind, ClosedCallSlots, closed_call_transfer,
    };
    let mut result = HashMap::default();
    if bindings.is_empty() {
        return result;
    }
    let mut projected_components = HashSet::default();
    for carrier in all_carriers {
        let ValueFlowCarrier::Location(location) = carrier else {
            continue;
        };
        let mut root = location.path().root();
        let mut projected = !location.path().selectors().is_empty();
        while let AccessPathRoot::FieldPath { base, .. } = root {
            projected = true;
            root = base;
        }
        if projected
            && let Some(component) = root_carrier(root)
                .and_then(|root| carriers.get(&root))
                .map(|id| components[id.index()])
        {
            projected_components.insert(component);
        }
    }
    for (call, binding) in bindings {
        let ClosedCallSlots::Available(rows) = binding else {
            continue;
        };
        let mut slots = Vec::with_capacity(rows.len());
        for (index, location) in rows {
            let Some(carrier) =
                carriers.get(&ValueFlowCarrier::Location(Box::new(location.clone())))
            else {
                slots.clear();
                break;
            };
            slots.push((*index, *carrier));
        }
        if slots.len() != rows.len() {
            continue;
        }
        slots.sort_unstable_by_key(|(index, _)| *index);
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            continue;
        };
        let Some(transfer) = closed_call_transfer(
            call.procedure().semantics().certified_call(call.id()),
            CallContinuationKind::Normal,
        ) else {
            continue;
        };
        let mut overwritten = Vec::new();
        for index in transfer.overwritten_slots {
            let Ok(position) = slots.binary_search_by_key(&index, |(slot, _)| *slot) else {
                overwritten.clear();
                break;
            };
            overwritten.push(slots[position].1);
        }
        overwritten.sort_unstable();
        overwritten.dedup();
        let projected_result_demand = row
            .result
            .and_then(|value| call.procedure().value_handle(value))
            .map(ValueFlowCarrier::for_value)
            .and_then(|result| carriers.get(&result))
            .is_some_and(|id| projected_components.contains(&components[id.index()]))
            || previous
                .and_then(|rows| rows.get(call))
                .is_some_and(|row| row.projected_result_demand);
        result.insert(
            call.clone(),
            ClosedSlotLookup {
                slots: slots.into_boxed_slice(),
                overwritten: overwritten.into_boxed_slice(),
                projected_result_demand,
            },
        );
    }
    result
}

impl ValueFlowPlanBackbone {
    fn closed_call_slots(&self) -> &[ClosedCallSlotBinding] {
        self.closed_calls
            .as_deref()
            .map_or(&[], |data| data.slots.as_ref())
    }

    fn closed_call_boundaries(&self) -> &[ClosedCallBoundary] {
        self.closed_calls
            .as_deref()
            .map_or(&[], |data| data.boundaries.as_ref())
    }

    fn closed_slot(&self, call: &CallSiteHandle) -> Option<&ClosedSlotLookup> {
        self.closed_calls.as_deref()?.index.get(call)
    }

    fn rebuild_closed_calls(
        &self,
        carriers: &HashMap<ValueFlowCarrier, ValueFlowCarrierId>,
        all_carriers: &[ValueFlowCarrier],
        components: &[usize],
    ) -> Option<Box<ClosedCallPlanData>> {
        let previous = self.closed_calls.as_deref()?;
        Some(Box::new(ClosedCallPlanData {
            slots: previous.slots.clone(),
            boundaries: previous.boundaries.clone(),
            index: build_closed_slot_index(
                &previous.slots,
                carriers,
                all_carriers,
                components,
                Some(&previous.index),
            ),
        }))
    }
}

fn same_plan_structure(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    same_plan_input_structure(left, right)
        && left.other_quality == right.other_quality
        && left.endpoint_quality == right.endpoint_quality
        && left.backbone.classified_carriers == right.backbone.classified_carriers
        && left.pruned_sources == right.pruned_sources
        && left.retained_obligations == right.retained_obligations
        && left.backbone.excluded == right.backbone.excluded
}

/// Compare the question-defining inputs of two plans.
///
/// Kill-carrying plans register sanitizer ports as auxiliary sources, so
/// classified carriers and derived quality legitimately differ; callers
/// establish execution completeness separately.
fn same_plan_input_structure(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    same_propagation_configuration(left, right)
        && left.backbone.carriers == right.backbone.carriers
        && left.backbone.carrier_keys == right.backbone.carrier_keys
        && left.backbone.carrier_ids == right.backbone.carrier_ids
        && left.backbone.local_rules == right.backbone.local_rules
        && left.backbone.call_rules == right.backbone.call_rules
        && left.backbone.fallback_profiles == right.backbone.fallback_profiles
        && left.backbone.fallback_locations == right.backbone.fallback_locations
        && left.backbone.closed_call_slots() == right.backbone.closed_call_slots()
        && left.backbone.closed_call_boundaries() == right.backbone.closed_call_boundaries()
        && left.backbone.summary_location_bindings == right.backbone.summary_location_bindings
        && left.backbone.sinks.len() == right.backbone.sinks.len()
        && {
            let lists = TriggerListEquality::default();
            left.backbone
                .sinks
                .iter()
                .zip(&right.backbone.sinks)
                .all(|(a, b)| {
                    a.id == b.id
                        && a.carrier == b.carrier
                        && same_sink_spec(left, &a.spec, right, &b.spec, &lists)
                })
        }
        && left.backbone.resolved_external_calls == right.backbone.resolved_external_calls
        && left.backbone.collection_cell_calls == right.backbone.collection_cell_calls
        && left.backbone.collection_executed_targets == right.backbone.collection_executed_targets
        && left.backbone.payload_calls == right.backbone.payload_calls
        && left.backbone.payload_projections == right.backbone.payload_projections
        && left.first_incomplete_cause == right.first_incomplete_cause
        && left.incomplete_causes == right.incomplete_causes
        && left.backbone.snapshot_discoveries == right.backbone.snapshot_discoveries
        && left.backbone.snapshot_selection_domains == right.backbone.snapshot_selection_domains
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
        self.backbone.external_summaries.fingerprint().hash(state);
        self.backbone.curated_call_models.len().hash(state);
        for model in &self.backbone.curated_call_models {
            model.call().hash(state);
            model.model().fingerprint().hash(state);
        }
        self.backbone.modeled_boundaries.hash(state);
        self.backbone.carrier_keys.hash(state);
        self.backbone.local_rules.hash(state);
        self.contextual_bindings.hash(state);
        self.backbone.call_rules.hash(state);
        self.backbone.fallback_profiles.hash(state);
        self.backbone.closed_call_slots().hash(state);
        self.backbone.closed_call_boundaries().hash(state);
        self.backbone.summary_location_bindings.hash(state);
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
        self.backbone.sinks.len().hash(state);
        // Probes share interned trigger lists: fingerprint each list once.
        let mut list_fingerprints = HashMap::<ValueFlowSourceListId, u64>::default();
        for sink in &self.backbone.sinks {
            sink.id.hash(state);
            let spec = &sink.spec;
            spec.key().hash(state);
            spec.point().hash(state);
            spec.phase().hash(state);
            spec.carrier().hash(state);
            spec.proof().hash(state);
            spec.completeness().hash(state);
            spec.dispatch_obligations().hash(state);
            sink.carrier.hash(state);
            if let Some((list, edge)) = spec.conditional_activation() {
                b"conditional-activation-input".hash(state);
                list_fingerprints
                    .entry(list)
                    .or_insert_with(|| {
                        use std::hash::Hasher;
                        let mut hasher = std::collections::hash_map::DefaultHasher::new();
                        self.source_list_keys(list).hash(&mut hasher);
                        hasher.finish()
                    })
                    .hash(state);
                edge.hash(state);
            }
        }
        self.edge_kills.len().hash(state);
        for kill in &self.edge_kills {
            kill.point.hash(state);
            kill.target.hash(state);
            kill.kind.hash(state);
            if kill.call_to_return {
                kill.call_to_return.hash(state);
            }
            kill.carrier.hash(state);
            self.source_list_keys(kill.sources).hash(state);
            if let Some(labels) = &kill.labels {
                b"edge_kill_labels".hash(state);
                labels.hash(state);
            }
        }
        self.backbone.snapshot_procedures.hash(state);
        self.backbone.binding_pairs.hash(state);
        self.backbone.callback_entries.hash(state);
        self.backbone.resolved_external_calls.hash(state);
        self.backbone.collection_cell_calls.hash(state);
        self.backbone.collection_executed_targets.hash(state);
        if !self.backbone.payload_projections.is_empty() {
            b"selected-payload-projection".hash(state);
            self.backbone.payload_calls.hash(state);
            self.backbone.payload_projections.hash(state);
        }
        self.discovery_status.hash(state);
        self.other_quality.hash(state);
        self.endpoint_quality.hash(state);
        self.pruned_sources.hash(state);
        self.retained_obligations.hash(state);
        // Hash set iteration is nondeterministic; sort independent key hashes.
        let mut excluded_hashes = self
            .backbone
            .excluded
            .iter()
            .map(|key| {
                use std::hash::Hasher;
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                key.hash(&mut hasher);
                hasher.finish()
            })
            .collect::<Vec<_>>();
        excluded_hashes.sort_unstable();
        excluded_hashes.hash(state);
        let mut carrier_hashes = self
            .backbone
            .classified_carriers
            .iter()
            .map(|carrier| {
                use std::hash::Hasher;
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                carrier.hash(&mut hasher);
                hasher.finish()
            })
            .collect::<Vec<_>>();
        carrier_hashes.sort_unstable();
        carrier_hashes.hash(state);
        self.first_incomplete_cause.hash(state);
        self.incomplete_causes.hash(state);
        self.backbone.snapshot_discoveries.hash(state);
        self.non_snapshot_discovery_complete.hash(state);
        self.ambiguous_dispatch.hash(state);
        self.discovery_complete.hash(state);
        self.structural_discovery_complete.hash(state);
        if !self.backbone.incomplete_binding_calls.is_empty() {
            b"incomplete_binding_calls".hash(state);
            self.backbone.incomplete_binding_calls.hash(state);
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
        let points: Box<[_]> = ProcedureFeasibility::new(procedure.semantics())
            .dead_points()
            .collect();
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
    handle: &brokk_bifrost_analysis::analyzer::semantic::ProcedureLocalHandle<I>,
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
        Cause::CallBindingPort {
            call,
            callee,
            reason,
        } => format!(
            "call_binding_port {:?}",
            (
                public_local_key(call),
                procedure_public_digest(callee),
                reason
            )
        ),
        Cause::OutputWritebackUnproven { call, port } => {
            format!(
                "output_writeback_unproven {:?}",
                (public_local_key(call), port)
            )
        }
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
        digest.push(self.backbone.external_summaries.fingerprint().as_bytes());
        digest.push(format!("{:?}", self.contextual_bindings).as_bytes());
        for model in &self.backbone.curated_call_models {
            digest.push(
                format!("{:?}", procedure_public_digest(model.call().procedure())).as_bytes(),
            );
            digest.push(format!("{:?}", model.call().id()).as_bytes());
            digest.push(model.model().fingerprint().as_bytes());
        }
        for key in &self.backbone.carrier_keys {
            digest.push(key.stable_fingerprint().as_bytes());
        }
        // Each entry is a fixed-width digest, and a plan nothing narrowed keeps
        // its identity.
        if !self.backbone.call_unwritable_globals.is_empty() {
            digest.push(b"call_unwritable_globals");
            for key in self.call_unwritable_global_keys() {
                digest.push(key.stable_fingerprint().as_bytes());
            }
        }
        // The solver may retain equally keyed relations in input order while
        // their proof or overwrite verdict differs. Public identity hashes
        // the rule multiset, independent of that ordering.
        let mut local_rule_entries = self
            .backbone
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
                        self.backbone.carrier_keys[rule.source.index()].stable_fingerprint(),
                        self.backbone.carrier_keys[rule.target.index()].stable_fingerprint(),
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
        for rule in &self.backbone.call_rules {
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
                        self.backbone.carrier_keys[rule.source.index()].stable_fingerprint(),
                        self.backbone.carrier_keys[rule.target.index()].stable_fingerprint(),
                        &rule.proof,
                        &rule.completeness
                    )
                )
                .as_bytes(),
            );
        }
        for profile in &self.backbone.fallback_profiles {
            digest.push(
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(profile.call.procedure()),
                        profile.call.id(),
                        profile
                            .inputs
                            .iter()
                            .map(|id| self.backbone.carrier_keys[id.index()].stable_fingerprint())
                            .collect::<Vec<_>>(),
                        &profile.reachable_components,
                        profile
                            .normal_output
                            .map(|id| self.backbone.carrier_keys[id.index()].stable_fingerprint()),
                        profile
                            .exceptional_output
                            .map(|id| self.backbone.carrier_keys[id.index()].stable_fingerprint())
                    )
                )
                .as_bytes(),
            );
        }
        for binding in &self.backbone.summary_location_bindings {
            digest.push(
                format!(
                    "{:?}",
                    (
                        procedure_public_digest(binding.call.procedure()),
                        binding.call.id(),
                        &binding.port,
                        binding
                            .carrier
                            .map(|id| self.backbone.carrier_keys[id.index()].stable_fingerprint())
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
                        kill.call_to_return,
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
        // Probes share interned trigger lists: write each list once, in sink
        // order, and name it by that position afterwards.
        let mut trigger_list_ordinals = HashMap::<ValueFlowSourceListId, usize>::default();
        for sink in &self.backbone.sinks {
            if let Some((list, edge)) = sink.spec.conditional_activation() {
                let next = trigger_list_ordinals.len();
                let ordinal = *trigger_list_ordinals.entry(list).or_insert_with(|| {
                    digest.push(b"conditional-activation-list");
                    digest.push(format!("{:?}", self.public_source_list_keys(list)).as_bytes());
                    next
                });
                digest.push(b"conditional-activation-input");
                digest.push(format!("{:?}", (ordinal, edge)).as_bytes());
            }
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
        for procedure in &self.backbone.snapshot_procedures {
            digest.push(procedure_public_digest(procedure).as_bytes());
        }
        for (call, callee) in &self.backbone.binding_pairs {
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
        for (call, callee) in &self.backbone.callback_entries {
            digest.push(
                format!(
                    "{:?}",
                    (
                        "callback_entry",
                        procedure_public_digest(call.procedure()),
                        call.id(),
                        procedure_public_digest(callee)
                    )
                )
                .as_bytes(),
            );
        }
        for call in &self.backbone.resolved_external_calls {
            digest.push(format!("{:?}", public_local_key(call)).as_bytes());
        }
        for call in &self.backbone.collection_cell_calls {
            digest.push(format!("{:?}", public_local_key(call)).as_bytes());
        }
        for (call, locator, available) in &self.backbone.collection_executed_targets {
            digest.push(format!("{:?}", public_local_key(call)).as_bytes());
            digest.push(stable_locator_digest(locator).as_bytes());
            digest.push(&[u8::from(*available)]);
        }
        digest.push(
            format!(
                "{:?}",
                (
                    &self.discovery_status,
                    self.first_incomplete_cause
                        .as_ref()
                        .map(public_incomplete_cause),
                    self.backbone
                        .snapshot_discoveries
                        .iter()
                        .map(public_snapshot_discovery)
                        .collect::<Vec<_>>(),
                    self.non_snapshot_discovery_complete,
                    self.endpoint_discovery_complete,
                    self.backbone
                        .incomplete_binding_calls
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
        if self.sources.is_empty() || self.backbone.sinks.is_empty() {
            return Some(Reason::MissingEndpoint);
        }
        if self
            .sources
            .iter()
            .any(|source| source.spec.activation_triggers().is_some())
            || self
                .backbone
                .sinks
                .iter()
                .any(|sink| sink.spec.conditional_activation().is_some())
        {
            return Some(Reason::ConditionalSource);
        }
        if self
            .sources
            .iter()
            .any(|source| !source.spec.dispatch_obligations().is_empty())
            || self
                .backbone
                .sinks
                .iter()
                .any(|sink| !sink.spec.dispatch_obligations().is_empty())
        {
            return Some(Reason::EndpointDispatchObligation);
        }
        if !self.backbone.curated_call_models.is_empty() {
            return Some(Reason::CuratedModel);
        }
        if self.backbone.external_summaries != ExternalSemanticSummarySet::default() {
            return Some(Reason::ExternalSummary);
        }
        if !self.backbone.summary_location_bindings.is_empty() {
            return Some(Reason::SummaryLocation);
        }
        if !self.edge_kills.is_empty() {
            return Some(Reason::EdgeKill);
        }
        if self
            .backbone
            .local_rules
            .iter()
            .any(|rule| rule.policy_local)
        {
            return Some(Reason::AuthoredLocalRule);
        }
        if self.backbone.call_rules.iter().any(|rule| {
            rule.source == rule.target
                && matches!(rule.kind, CallFlowRuleKind::NormalReturn)
                && rule.transfer.is_none()
        }) {
            return Some(Reason::ReturnedCallableCapture);
        }
        if self
            .backbone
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
    #[doc(hidden)]
    pub fn without_call_value_inputs_to(
        mut self,
        container_parameters: &HashSet<ProcedurePortHandle>,
    ) -> Self {
        let container_parameter_ids = container_parameters
            .iter()
            .filter_map(|parameter| {
                self.backbone
                    .carrier_ids
                    .get(&ValueFlowCarrier::Port(parameter.clone()))
                    .copied()
            })
            .collect::<HashSet<_>>();
        if container_parameter_ids.is_empty() {
            return self;
        }
        let mut call_rules =
            std::mem::take(&mut Arc::make_mut(&mut self.backbone).call_rules).into_vec();
        call_rules.retain(|rule| {
            rule.kind != CallFlowRuleKind::Call || !container_parameter_ids.contains(&rule.target)
        });
        Arc::make_mut(&mut self.backbone).call_rule_reverse_index =
            build_call_rule_reverse_index(&call_rules);
        Arc::make_mut(&mut self.backbone).call_rules = call_rules.into_boxed_slice();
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
    #[doc(hidden)]
    pub fn retain_flows_reaching(
        mut self,
        demands: impl IntoIterator<Item = ValueFlowCarrier>,
    ) -> Self {
        if self.backbone.sinks.is_empty() {
            return self;
        }
        let mut relevant = demands
            .into_iter()
            .filter_map(|carrier| self.backbone.carrier_ids.get(&carrier).copied())
            .collect::<HashSet<_>>();
        relevant.extend(self.backbone.sinks.iter().map(|sink| sink.carrier));
        relevant.extend(
            self.edge_kills
                .iter()
                .filter_map(|kill| self.backbone.carrier_ids.get(&kill.carrier).copied()),
        );
        // A retained summary-location binding may be read or written by a
        // semantic summary without a concrete local rule spelling that
        // transfer. Keep its component demanded rather than trying to infer a
        // smaller contract from summary internals.
        relevant.extend(
            self.backbone
                .summary_location_bindings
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
            self.backbone.carriers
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
            for rule in self.backbone.local_rules.iter().rev() {
                if relevant.contains(&rule.target) && relevant.insert(rule.source) {
                    changed = true;
                }
            }
            for rule in self.backbone.call_rules.iter().rev() {
                if relevant.contains(&rule.target) && relevant.insert(rule.source) {
                    changed = true;
                }
            }
            for profile in &self.backbone.fallback_profiles {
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
        retained_source_ids.extend(
            self.backbone
                .sinks
                .iter()
                .filter_map(|sink| sink.spec.conditional_activation())
                .map(|(list, _)| list)
                .collect::<HashSet<_>>()
                .into_iter()
                .flat_map(|list| self.source_list(list))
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
        // Retain observations, not their classification: a later model may
        // change which procedures the solver enters.
        let mut pruned = self.pruned_sources.into_vec();
        pruned.extend(self.source_key_order.iter().filter_map(|id| {
            let source = &self.sources[id.index()];
            (!retained_source_ids.contains(id)).then(|| PrunedSource {
                key: source.spec.key().clone(),
                point: source.spec.point().clone(),
                evidence_complete: matches!(source.spec.proof(), ProofStatus::Proven)
                    && matches!(source.spec.completeness(), EvidenceCompleteness::Complete),
            })
        }));
        self.pruned_sources = canonical_pruned_sources(pruned);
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
            .chain(
                self.backbone
                    .sinks
                    .iter()
                    .filter_map(|sink| sink.spec.conditional_activation().map(|(list, _)| list)),
            )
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
        for sink in &mut Arc::make_mut(&mut self.backbone).sinks {
            if let Some((list, ending)) = sink.spec.conditional_activation() {
                sink.spec = sink
                    .spec
                    .clone()
                    .at_conditional_activation(list_remap[&list], ending);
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
        self.edge_kill_index = build_edge_kill_index(&self.edge_kills, &self.backbone.carrier_ids)
            .expect("retained kills keep their carriers");

        let sliced_local_rules = self
            .backbone
            .local_rules
            .iter()
            .filter(|rule| relevant.contains(&rule.target))
            .cloned()
            .collect::<Box<[_]>>();
        Arc::make_mut(&mut self.backbone).rules_sliced |=
            sliced_local_rules.len() != self.backbone.local_rules.len();
        Arc::make_mut(&mut self.backbone).local_rules = sliced_local_rules;
        Arc::make_mut(&mut self.backbone).call_rules = self
            .backbone
            .call_rules
            .iter()
            .filter(|rule| relevant.contains(&rule.target))
            .cloned()
            .collect();
        Arc::make_mut(&mut self.backbone).local_rule_point_index =
            build_local_rule_point_index(&self.backbone.local_rules);
        Arc::make_mut(&mut self.backbone).call_rule_reverse_index =
            build_call_rule_reverse_index(&self.backbone.call_rules);
        // Keep the original fallback components and profiles. They are a
        // conservative boundary contract and participate in reusable-summary
        // identity; deriving them from the smaller execution slice would turn
        // an optimization into a semantic change.
        self.with_refreshed_endpoint_quality()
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
            Vec::new(),
        )
    }

    /// Bind models before freezing carrier IDs. Projected endpoints introduce
    /// exact component demands that native snapshots need not already contain.
    #[allow(clippy::too_many_arguments)]
    /// Every (call, target) at which a write-bearing summary can apply must
    /// appear in `boundaries`. Production dispatch discovery creates a
    /// `Dispatch(call)` provenance owner for every boundary in
    /// `workspace_oracle/dispatch.rs` when publishing its relation arena.
    /// An applied write without a proof or observer from these receipts panics.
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
        unmodeled_callbacks: Vec<(CallSiteHandle, ProcedureHandle)>,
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
            unmodeled_callbacks,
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
            Vec::new(),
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
        unmodeled_callbacks: Vec<(CallSiteHandle, ProcedureHandle)>,
    ) -> Result<Self, ValueFlowPlanError> {
        validate_external_summaries(&external_summaries, &root, unmodeled_call_behavior)?;
        let endpoint_projections = has_endpoint_projections(&external_summaries);
        let ValueFlowSources {
            specs: sources,
            lists: source_lists,
        } = sources;
        if sources.len() > limits.max_sources() || sinks.len() > limits.max_sinks() {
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
        // Probes share interned trigger lists, so walk each list once.
        let mut checked_lists = HashSet::default();
        for sink in &sinks {
            if let Some((list, ending)) = sink.conditional_activation() {
                if checked_lists.insert(list) {
                    let ids = source_lists
                        .get_checked(list)
                        .ok_or(ValueFlowPlanError::InvalidSourceActivation)?;
                    if ids.is_empty() || ids.iter().any(|id| id.index() >= sources.len()) {
                        return Err(ValueFlowPlanError::InvalidSourceActivation);
                    }
                }
                // The solver applies an ending only on a matching local edge,
                // so an ending that is not a successor never observes.
                if ending.is_some_and(|(target, kind)| {
                    !successor_edge_exists(sink.point(), target, kind)
                }) {
                    return Err(ValueFlowPlanError::InvalidSourceActivation);
                }
            }
        }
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
        let has_exact_calls = !root.semantics().certified_calls().is_empty()
            || snapshots.iter().any(|input| {
                !input
                    .value()
                    .procedure()
                    .semantics()
                    .certified_calls()
                    .is_empty()
            });
        let mut closed_call_slots = Vec::new();
        let mut closed_call_boundaries = Vec::new();
        if has_exact_calls {
            for boundary in boundaries {
                if matches!(
                    boundary.kind,
                    DispatchBoundaryKind::Deferred { .. }
                        | DispatchBoundaryKind::HierarchyUnenumerated
                        | DispatchBoundaryKind::Truncated
                ) {
                    continue;
                }
                let mut owners = boundary.provenance.iter().filter_map(|provenance| {
                    let brokk_bifrost_analysis::analyzer::semantic::OracleRelationOwner::Dispatch(call) = provenance.owner() else { return None };
                    call.procedure().semantics().certified_call(call.id()).is_some().then_some(call)
                }).peekable();
                if owners.peek().is_none() {
                    continue;
                }
                let target_shape = closed_call_target_shape_key(boundary);
                for call in owners {
                    let incompatible_model = external_summaries
                        .summary_for_call_boundary(call, &boundary.kind)
                        .is_some_and(|(summary, shape)| {
                            shape.authority
                                != crate::dataflow::ExternalSummaryShapeAuthority::ResolverValidated
                                || !matches!(summary.origin(), SummaryOrigin::External(_))
                                || !crate::semantic_summary::closed_call_may_replace_summary_flows(
                                    summary,
                                )
                        });
                    closed_call_boundaries.push((
                        call.clone(),
                        boundary.kind.clone(),
                        incompatible_model,
                        target_shape,
                    ));
                }
            }
        }
        closed_call_boundaries.sort_by(|left, right| {
            compare_calls(&left.0, &right.0)
                .then_with(|| left.1.cmp(&right.1))
                .then_with(|| left.2.cmp(&right.2))
                .then_with(|| left.3.cmp(&right.3))
        });
        closed_call_boundaries.dedup();
        let mut relation_count = 0usize;
        let mut relation_admission = PlanRelationAdmission::new(limits.max_relations());
        let mut unavailable_receivers = Vec::new();
        for input in &snapshots {
            for receiver in input.value().member_receivers() {
                if receiver.preparation()
                    != Some(brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation::CopyValue)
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
        let mut collection_executed_targets = Vec::new();
        for boundary in boundaries {
            let Some(executed) = boundary.executed_external_target() else {
                continue;
            };
            for relation in boundary.provenance.iter() {
                let brokk_bifrost_analysis::analyzer::semantic::OracleRelationOwner::Dispatch(call) =
                    relation.owner()
                else {
                    continue;
                };
                if collection_cell_calls
                    .binary_search_by(|candidate| compare_calls(candidate, call))
                    .is_ok()
                {
                    let locator = executed.locator().clone();
                    let available = external_summaries
                        .summary_for_call_target(call, ExternalSummaryCallSlot::Executed, &locator)
                        .is_some();
                    collection_executed_targets.push((call.clone(), locator, available));
                }
            }
        }
        collection_executed_targets
            .sort_by(|a, b| compare_calls(&a.0, &b.0).then_with(|| a.1.cmp(&b.1)));
        collection_executed_targets.dedup();
        for index in 1..collection_executed_targets.len() {
            if compare_calls(
                &collection_executed_targets[index - 1].0,
                &collection_executed_targets[index].0,
            ) == Ordering::Equal
            {
                collection_executed_targets[index - 1].2 = false;
                collection_executed_targets[index].2 = false;
            }
        }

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
        // A closure passed to a call with no candidate body (#17223). Only an
        // entry whose call and closure are both mounted here can be visited,
        // and the same filter bounds entry for policy discovery.
        let mounted = snapshot_procedures
            .iter()
            .map(ProcedureHandle::durable_key)
            .collect::<HashSet<_>>();
        let mut callback_entries = mounted_callback_entries(unmodeled_callbacks, &mounted);
        callback_entries.sort_by(|left, right| {
            compare_calls(&left.0, &right.0).then_with(|| compare_procedures(&left.1, &right.1))
        });
        callback_entries.dedup_by(|left, right| {
            compare_calls(&left.0, &right.0) == Ordering::Equal
                && compare_procedures(&left.1, &right.1) == Ordering::Equal
        });
        drop(mounted);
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
        // Input quality is judged over every procedure the solve may enter,
        // which also counts binding callees whose callers are not known to
        // be entered. Endpoints in such bodies already fail closed as
        // unentered; their incomplete snapshots must still open the plan.
        let discovery_scope = possibly_entered_procedures(
            &root,
            binding_pairs.iter().map(|(call, callee)| (call, callee)),
            &callback_entries,
            unmodeled_call_behavior,
        );
        let mut caller_origins = CallerOriginIndexes::default();
        // Same region inputs for every snapshot; retain success and refusal alike.
        let region_dependencies = std::cell::OnceCell::new();
        let mut snapshot_discoveries = Vec::with_capacity(snapshots.len());
        for input in &snapshots {
            validate_mount(input.value().procedure(), mount)?;
            // A procedure outside the discovery scope is neither entered nor a
            // binding callee, so no point in it is reachable and its own input
            // quality cannot change a verdict. Its relations still
            // mount, but it opens no discovery here; otherwise a lambda with an
            // unlowered construct would abstain a region that never runs it.
            // What the region must not do is decide an endpoint bound inside
            // one, and the source and sink loops below catch exactly that.
            let in_scope = discovery_scope.contains(&input.value().procedure().durable_key());
            // A typed incomplete snapshot can still be answered by this plan's
            // own exact call evidence: call-target gaps by complete resolution
            // (#1952), or a formal constant-index identity by its exact caller
            // binding (#2856). The classifier closes only the matching gap
            // partition; every residual gap stays open.
            let discovery = if !in_scope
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
            if in_scope && !refined {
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
            for cert in procedure.semantics().certified_calls() {
                if let Some(slots) = input.value().closed_call_slots(cert.call()) {
                    let slots = if input.value().coverage() == CandidateCoverage::Truncated {
                        brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Unavailable
                    } else {
                        slots.clone()
                    };
                    if let brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Available(
                        rows,
                    ) = &slots
                    {
                        carrier_candidates.extend(rows.iter().map(|(_, location)| {
                            ValueFlowCarrier::Location(Box::new(location.clone()))
                        }));
                    }
                    closed_call_slots.push((
                        procedure
                            .call_site_handle(cert.call())
                            .expect("a projected call exists"),
                        slots,
                    ));
                }
            }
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
        closed_call_slots.sort_by(|left, right| compare_calls(&left.0, &right.0));
        let mut closed_call_slots_merged = Vec::<(
            CallSiteHandle,
            brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots,
        )>::new();
        for (call, slots) in closed_call_slots {
            if let Some((previous_call, previous_slots)) = closed_call_slots_merged.last_mut()
                && *previous_call == call
            {
                if *previous_slots != slots {
                    *previous_slots =
                        brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Unavailable;
                }
            } else {
                closed_call_slots_merged.push((call, slots));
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
            let binding = input.value();
            let open_result = binding
                .call()
                .procedure()
                .semantics()
                .call_site(binding.call().id())
                .and_then(|row| row.result)
                .and_then(|id| binding.call().procedure().value_handle(id))
                .and_then(|result| {
                    binding
                        .port_step(CallBindingPort::Result(&result))
                        .incomplete
                })
                // The plan delivers a directly awaited lazy call's return at
                // the await's resume (#18156), which closes this port.
                .filter(|reason| {
                    *reason != CallBindingPortIncomplete::AwaitResumeDelivery
                        || await_resume_return(binding).is_none()
                });
            if let Some(
                reason @ (CallBindingPortIncomplete::LoneResultOfMultiResultCallee
                | CallBindingPortIncomplete::UnmodeledAwait),
            ) = open_result
            {
                let cause = ValueFlowIncompleteCause::CallBindingPort {
                    call: binding.call().clone(),
                    callee: binding.callee().clone(),
                    reason: call_binding_port_reason(reason),
                };
                first_incomplete_cause.get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            let complete = open_result.is_none()
                && input.status().is_complete()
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
            if let Some((formal, result)) = await_resume_return(input.value()) {
                relation_admission.admit(1)?;
                carrier_candidates.push(ValueFlowCarrier::Port(formal));
                carrier_candidates.push(ValueFlowCarrier::for_value(result));
                relation_admission.appended_relation_carriers(2);
                relation_count += 1;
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
        let mut membership_admission = PlanRelationAdmission::new(limits.max_relations());
        let mut global_construction = GlobalLocationConstruction::new(limits.max_relations());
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
            &collection_executed_targets,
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
        let other_quality = OtherQuality {
            first: first_incomplete_cause.clone(),
            late_first: None,
            causes: canonical_incomplete_causes(incomplete_causes),
            non_snapshot_complete: non_snapshot_discovery_complete,
            discovery_complete,
            structural_complete: structural_discovery_complete,
        };
        for source in &sources {
            validate_event(source.point(), source.carrier(), mount)?;
            carrier_candidates.push(source.carrier().clone());
        }
        for sink in &sinks {
            validate_event(sink.point(), sink.carrier(), mount)?;
            carrier_candidates.push(sink.carrier().clone());
        }
        for kill in &edge_kills {
            validate_event(&kill.point, &kill.carrier, mount)?;
            if !successor_edge_exists(&kill.point, kill.target, kill.kind) {
                return Err(ValueFlowPlanError::InvalidEdgeKill);
            }
            carrier_candidates.push(kill.carrier.clone());
        }
        relation_count += projection_rules.len();
        assert_eq!(relation_count, relation_admission.count);
        assert!(relation_count <= limits.max_relations());
        debug_assert_eq!(
            first_incomplete_cause.is_some(),
            !discovery_complete,
            "the retained cause and discovery completeness must agree"
        );

        let CarrierIndex {
            carriers,
            carrier_keys,
            carrier_ids,
        } = assign_carrier_ids(carrier_candidates, limits.max_carriers())?;

        let mut local_rules = Vec::new();
        for input in snapshots {
            let (snapshot, _) = input.into_parts();
            for relation in snapshot.relations() {
                if endpoint_projections
                    && projected_model_read_collapse(
                        relation,
                        boundaries,
                        &external_summaries,
                        &collection_executed_targets,
                    )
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
        let fallback_locations = build_fallback_location_index(
            &carriers,
            &carrier_ids,
            &carrier_components,
            &HashSet::default(),
        );
        let fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&root)
                .chain(snapshot_procedures.iter())
                .collect::<Vec<_>>(),
            &carrier_ids,
            &carrier_components,
        );

        let edge_kill_index = build_edge_kill_index(&edge_kills, &carrier_ids)?;
        let classified_carriers = sources
            .iter()
            .map(|source| source.carrier().clone())
            .chain(sinks.iter().map(|sink| sink.carrier().clone()))
            .collect();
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
        let probe_index = build_probe_index(&bound_sinks);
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
        debug_assert!(binding_pairs.len() <= limits.max_relations());
        let call_binding_index = CallBindingIndex::new(&binding_pairs, &incomplete_binding_calls);
        let closed_slot_index = build_closed_slot_index(
            &closed_call_slots_merged,
            &carrier_ids,
            &carriers,
            &carrier_components,
            None,
        );
        let mut modeled_boundaries = Vec::new();
        for boundary in boundaries {
            for call in boundary_calls(boundary) {
                let Some((target, slot)) =
                    projection_summary_target(boundary, call, &collection_executed_targets)
                else {
                    continue;
                };
                let Some((summary, _)) =
                    external_summaries.summary_for_call_target(call, slot, target)
                else {
                    continue;
                };
                if summary.transfers().iter().any(|transfer| {
                    matches!(
                        transfer.exit().port().root(),
                        SummaryPort::Receiver | SummaryPort::Parameter(_)
                    )
                }) {
                    modeled_boundaries.push((call.clone(), boundary.kind.clone()));
                }
            }
        }
        modeled_boundaries.sort_by(|left, right| {
            compare_calls(&left.0, &right.0).then_with(|| left.1.cmp(&right.1))
        });
        modeled_boundaries.dedup();
        Self {
            observer_limit: limits.max_sinks(),
            guard_projection_mode: Default::default(),
            backbone: Arc::new(ValueFlowPlanBackbone {
                external_summaries,
                curated_call_models: Box::default(),
                modeled_boundaries: Some(modeled_boundaries.into_boxed_slice()),
                interference_shared_carriers: interference_shared_carriers(&carriers),
                carriers: carriers.into_boxed_slice(),
                carrier_keys: carrier_keys.into_boxed_slice(),
                carrier_ids,
                local_rules: local_rules.into_boxed_slice(),
                local_rule_point_index,
                call_rules: call_rules.into_boxed_slice(),
                call_rule_reverse_index,
                fallback_profiles: fallback_profiles.into_boxed_slice(),
                fallback_locations,
                call_unwritable_globals: HashSet::default(),
                has_exact_calls,
                closed_calls: if closed_call_slots_merged.is_empty()
                    && closed_call_boundaries.is_empty()
                {
                    None
                } else {
                    Some(Box::new(ClosedCallPlanData {
                        slots: closed_call_slots_merged.into_boxed_slice(),
                        boundaries: closed_call_boundaries.into_boxed_slice(),
                        index: closed_slot_index,
                    }))
                },
                summary_location_bindings: unavailable_receivers.into_boxed_slice(),
                sinks: bound_sinks.into_boxed_slice(),
                sink_index,
                probe_index,
                rules_sliced: false,
                infeasible_points,
                snapshot_procedures: snapshot_procedures.into_boxed_slice(),
                classified_carriers,
                excluded,
                entered: HashSet::default(),
                binding_pairs: binding_pairs.into_boxed_slice(),
                callback_entries: callback_entries.into_boxed_slice(),
                resolved_external_calls: resolved_external_calls.into_boxed_slice(),
                collection_cell_calls: collection_cell_calls.into_boxed_slice(),
                collection_executed_targets: collection_executed_targets.into_boxed_slice(),
                payload_calls: payload_calls.into_boxed_slice(),
                payload_projections: payload_projections.into_boxed_slice(),
                call_binding_index,
                snapshot_discoveries: snapshot_discoveries.into_boxed_slice(),
                snapshot_completeness,
                snapshot_selection_domains: snapshot_selection_domains.into_boxed_slice(),
                incomplete_binding_calls: incomplete_binding_calls.into_boxed_slice(),
            }),
            root,
            unmodeled_call_behavior,
            endpoint_projections,
            contextual_bindings,
            source_key_order: source_key_order(&bound_sources),
            sources: bound_sources.into_boxed_slice(),
            source_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            discovery_status,
            other_quality,
            endpoint_quality: EndpointQuality::default(),
            pruned_sources: Box::default(),
            retained_obligations: Box::default(),
            first_incomplete_cause,
            incomplete_causes: Box::default(),
            non_snapshot_discovery_complete,
            endpoint_discovery_complete: true,
            ambiguous_dispatch,
            discovery_complete,
            structural_discovery_complete,
            owner: Arc::new(()),
        }
        .with_refreshed_entered()
        .with_refreshed_endpoint_quality()
        .with_callback_argument_rules()
    }

    fn with_refreshed_entered(mut self) -> Self {
        let eligible = self.backbone.binding_pairs.iter().filter(|(call, callee)| {
            !self.withholds_callback_entry(call, callee)
                && (self.curated_model_for_call(call).is_none()
                    || self.is_callback_entry(call, callee))
        });
        let entered = entered_procedures(
            &self.root,
            eligible.map(|(call, callee)| (call, callee)),
            &self.backbone.callback_entries,
            self.unmodeled_call_behavior,
        );
        Arc::make_mut(&mut self.backbone).entered = entered;
        self
    }

    fn classify_endpoints<'a>(
        &self,
        endpoints: impl IntoIterator<Item = (&'a ProgramPointHandle, bool, ValueFlowIncompleteCause)>,
    ) -> EndpointQuality {
        let mut quality = EndpointQuality {
            first: None,
            causes: Box::default(),
            complete: true,
            evidence_complete: true,
        };
        let mut causes = Vec::new();
        for (point, evidence, evidence_cause) in endpoints {
            let key = point.procedure().durable_key();
            let observed =
                self.backbone.entered.contains(&key) || self.backbone.excluded.contains(&key);
            if !evidence {
                causes.push(evidence_cause);
            } else if !observed {
                causes.push(ValueFlowIncompleteCause::UnenteredProcedure {
                    procedure: point.procedure().clone(),
                });
            }
            quality.complete &= evidence && observed;
            quality.evidence_complete &= evidence;
        }
        quality.first = causes.first().cloned();
        quality.causes = canonical_incomplete_causes(causes);
        quality
    }

    fn with_refreshed_endpoint_quality(mut self) -> Self {
        // Live and pruned sources are classified together in key order, as the
        // unsliced plan would, so slicing never changes which cause is first.
        let live = self.source_key_order.iter().map(|id| {
            let source = &self.sources[id.index()];
            (
                source.spec.key(),
                source.spec.point(),
                matches!(source.spec.proof(), ProofStatus::Proven)
                    && matches!(source.spec.completeness(), EvidenceCompleteness::Complete),
                ValueFlowIncompleteCause::SourceEvidence {
                    point: source.spec.point().clone(),
                },
            )
        });
        let sinks = self.backbone.sinks.iter().map(|sink| {
            (
                sink.spec.point(),
                matches!(sink.spec.proof(), ProofStatus::Proven)
                    && matches!(sink.spec.completeness(), EvidenceCompleteness::Complete),
                ValueFlowIncompleteCause::SinkEvidence {
                    point: sink.spec.point().clone(),
                },
            )
        });
        let pruned = self.pruned_sources.iter().map(|source| {
            (
                &source.key,
                &source.point,
                source.evidence_complete,
                ValueFlowIncompleteCause::SourceEvidence {
                    point: source.point.clone(),
                },
            )
        });
        // Both inputs are already in key order. Merge them in linear time,
        // keeping live observations first when keys compare equal.
        let mut live = live.peekable();
        let mut pruned = pruned.peekable();
        let sources = std::iter::from_fn(|| {
            let take_live = match (live.peek(), pruned.peek()) {
                (Some(left), Some(right)) => left.0 <= right.0,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return None,
            };
            let (_, point, evidence, cause) = if take_live {
                live.next()
            } else {
                pruned.next()
            }?;
            Some((point, evidence, cause))
        });
        let obligations = self.retained_obligations.iter().map(|source| {
            (
                &source.point,
                source.evidence_complete,
                ValueFlowIncompleteCause::SourceEvidence {
                    point: source.point.clone(),
                },
            )
        });
        let quality = self.classify_endpoints(sources.chain(sinks).chain(obligations));
        self.incomplete_causes = canonical_incomplete_causes(
            self.other_quality
                .causes
                .iter()
                .chain(quality.causes.iter())
                .cloned()
                .collect(),
        );
        self.first_incomplete_cause = self
            .other_quality
            .first
            .clone()
            .or_else(|| quality.first.clone())
            .or_else(|| self.other_quality.late_first.clone());
        self.non_snapshot_discovery_complete =
            self.other_quality.non_snapshot_complete && quality.complete;
        self.endpoint_discovery_complete = quality.complete;
        self.discovery_complete = self.other_quality.discovery_complete && quality.complete;
        self.structural_discovery_complete =
            self.other_quality.structural_complete && quality.evidence_complete;
        self.endpoint_quality = quality;
        debug_assert_eq!(
            self.first_incomplete_cause.is_some(),
            !self.discovery_complete,
            "the retained cause and discovery completeness must agree"
        );
        self
    }

    /// Bind what an entered callback's formals may receive under paranoid
    /// modeling (#17223).
    ///
    /// The unseen callee decides which values it passes to a callback it
    /// invokes. Paranoid modeling assumes it may pass any value the call
    /// itself was passed, so its receiver and each written argument may reach
    /// the callback's receiver and each of its formal parameters. Optimistic modeling adds no flow through an
    /// unseen body, so the formals receive nothing; require-model modeling
    /// does not enter the callback at all. A rule is added only between
    /// carriers this plan already holds, as for returned-callable captures.
    fn with_callback_argument_rules(mut self) -> Result<Self, ValueFlowPlanError> {
        if self.unmodeled_call_behavior != UnmodeledCallBehavior::Paranoid
            || self.backbone.callback_entries.is_empty()
        {
            return Ok(self);
        }
        let mut bound = Vec::new();
        for (call, closure) in self.backbone.callback_entries.iter() {
            let row = call
                .procedure()
                .semantics()
                .call_site(call.id())
                .ok_or(ValueFlowPlanError::StaleReturnedCallable)?;
            let mut ordinals = closure
                .semantics()
                .values()
                .iter()
                .filter_map(|value| match value.kind {
                    SemanticValueKind::Parameter { ordinal, .. } => Some(ordinal),
                    _ => None,
                })
                .collect::<Vec<_>>();
            ordinals.sort_unstable();
            ordinals.dedup();
            // The callee may also choose the callback's receiver (`this`).
            let formals = ProcedurePortHandle::receiver(closure.clone())
                .into_iter()
                .chain(ordinals.into_iter().filter_map(|ordinal| {
                    ProcedurePortHandle::parameter(closure.clone(), ordinal).ok()
                }))
                .collect::<Vec<_>>();
            // The receiver is an input the callee holds as well.
            let inputs = row
                .receiver
                .into_iter()
                .chain(row.arguments.iter().map(|argument| argument.value));
            for input in inputs {
                let Some(actual) = call.procedure().value_handle(input) else {
                    continue;
                };
                let Some(source) = self.carrier_id(&ValueFlowCarrier::for_value(actual)) else {
                    continue;
                };
                for port in &formals {
                    let Some(target) = self.carrier_id(&ValueFlowCarrier::Port(port.clone()))
                    else {
                        continue;
                    };
                    // Bound the cross-product as it grows, not after.
                    if self.backbone.call_rules.len().saturating_add(bound.len())
                        >= MAX_VALUE_FLOW_RELATIONS
                    {
                        return Err(ValueFlowPlanError::LimitExceeded);
                    }
                    bound.push((call.clone(), closure.clone(), source, target));
                }
            }
        }
        let mut rules =
            std::mem::take(&mut Arc::make_mut(&mut self.backbone).call_rules).into_vec();
        rules.extend(
            bound
                .into_iter()
                .map(|(call, callee, source, target)| CallFlowRule {
                    context: OracleCallContext::empty(),
                    call,
                    callee,
                    kind: CallFlowRuleKind::Call,
                    transfer: None,
                    source,
                    target,
                    proof: ProofStatus::Unproven(
                        "an unmodeled callee may pass any argument to its callback".into(),
                    ),
                    completeness: EvidenceCompleteness::Partial(
                        "an unmodeled callee may pass any argument to its callback".into(),
                    ),
                }),
        );
        rules.sort_by(compare_call_rules);
        merge_duplicate_call_rules(&mut rules);
        Arc::make_mut(&mut self.backbone).call_rule_reverse_index =
            build_call_rule_reverse_index(&rules);
        Arc::make_mut(&mut self.backbone).call_rules = rules.into_boxed_slice();
        Ok(self)
    }

    /// Whether no fact may cross the call edge from `call` into `callee`:
    /// the edge enters a callback that an unmodeled call may invoke, and the
    /// plan's call modeling requires a model before admitting that (#17223).
    #[doc(hidden)]
    pub fn withholds_callback_entry(
        &self,
        call: &CallSiteHandle,
        callee: &ProcedureHandle,
    ) -> bool {
        self.unmodeled_call_behavior == UnmodeledCallBehavior::RequireModel
            && self.is_callback_entry(call, callee)
    }

    /// Whether `call` into `callee` enters a callback an unmodeled call may
    /// invoke (#17223), rather than a callee of the call.
    #[doc(hidden)]
    pub fn is_callback_entry(&self, call: &CallSiteHandle, callee: &ProcedureHandle) -> bool {
        self.backbone
            .callback_entries
            .binary_search_by(|(entry_call, entry_callee)| {
                compare_calls(entry_call, call)
                    .then_with(|| compare_procedures(entry_callee, callee))
            })
            .is_ok()
    }

    #[doc(hidden)]
    pub const fn endpoint_projections_enabled(&self) -> bool {
        self.endpoint_projections
    }

    #[doc(hidden)]
    pub fn interference_may_modify_carrier(
        &self,
        procedure: &ProcedureHandle,
        carrier: ValueFlowCarrierId,
    ) -> bool {
        self.carrier(carrier)
            .is_some_and(|value| matches!(value, ValueFlowCarrier::Location(_)))
            && (self.carrier(carrier).and_then(ValueFlowCarrier::procedure) != Some(procedure)
                || self.backbone.interference_shared_carriers[carrier.index()])
    }

    /// Set once by the policy plan constructor; projection readers inherit it.
    pub fn with_guard_projection_mode(
        mut self,
        mode: brokk_bifrost_analysis::analyzer::semantic::partial_flow::GuardProjectionMode,
    ) -> Self {
        self.guard_projection_mode = mode;
        self
    }

    /// The global locations this plan's unmodeled-call fallback treats as both
    /// written and read by every such call.
    pub fn unmodeled_call_globals(&self) -> impl Iterator<Item = &AbstractLocation> {
        self.backbone
            .fallback_locations
            .bounded_globals
            .iter()
            .map(|id| match &self.backbone.carriers[id.index()] {
                ValueFlowCarrier::Location(location) => location.as_ref(),
                carrier => unreachable!("fallback global is not a location: {carrier:?}"),
            })
    }

    /// Keys of the withdrawn globals, in key order. A plan derived from this
    /// one can drop a carrier, so the keys come from the globals themselves.
    fn call_unwritable_global_keys(&self) -> Vec<ValueFlowCarrierKey> {
        let mut keys = self
            .backbone
            .call_unwritable_globals
            .iter()
            .map(|carrier| {
                carrier
                    .stable_key()
                    .expect("the global was keyed when its plan was built")
            })
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys
    }

    /// Withdraw globals that a language proved no unmodeled call can write
    /// (#21675). Such a call still reads them, since their own initializers can
    /// carry a label.
    pub fn with_call_unwritable_globals(
        mut self,
        locations: impl IntoIterator<Item = AbstractLocation>,
    ) -> Self {
        let withdrawn = locations
            .into_iter()
            .map(|location| ValueFlowCarrier::Location(Box::new(location)))
            .collect::<HashSet<_>>();
        if withdrawn.is_empty() {
            return self;
        }
        let ids = withdrawn
            .iter()
            .map(|carrier| {
                self.carrier_id(carrier)
                    .expect("a withdrawn global is one of this plan's carriers")
            })
            .collect::<HashSet<_>>();
        let backbone = Arc::make_mut(&mut self.backbone);
        let locations = &mut backbone.fallback_locations;
        locations.bounded_globals.retain(|id| !ids.contains(id));
        locations.read_only_globals.extend(ids);
        locations.read_only_globals.sort_unstable();
        backbone.call_unwritable_globals.extend(withdrawn);
        self
    }

    pub const fn guard_projection_mode(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::semantic::partial_flow::GuardProjectionMode {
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
        for procedure in &self.backbone.snapshot_procedures {
            visit(procedure.artifact());
        }
        for (call, callee) in self
            .backbone
            .binding_pairs
            .iter()
            .chain(&self.backbone.callback_entries)
        {
            visit(call.procedure().artifact());
            visit(callee.artifact());
        }
        for call in &self.backbone.resolved_external_calls {
            visit(call.procedure().artifact());
        }
        for call in &self.backbone.collection_cell_calls {
            visit(call.procedure().artifact());
        }
        for carrier in self
            .backbone
            .carriers
            .iter()
            .chain(&self.backbone.classified_carriers)
            .chain(&self.backbone.call_unwritable_globals)
        {
            carrier.for_each_retained_artifact(&mut visit);
        }
        for rule in &self.backbone.call_rules {
            for call in rule.context.calls() {
                visit(call.procedure().artifact());
            }
        }
        for rule in &self.backbone.local_rules {
            visit(rule.point.procedure().artifact());
        }
        for rule in &self.backbone.call_rules {
            visit(rule.call.procedure().artifact());
            visit(rule.callee.artifact());
        }
        for profile in &self.backbone.fallback_profiles {
            visit(profile.call.procedure().artifact());
        }
        for model in &self.backbone.curated_call_models {
            visit(model.call().procedure().artifact());
        }
        for binding in &self.backbone.summary_location_bindings {
            visit(binding.call.procedure().artifact());
        }
        let mut selected_artifacts = None;
        for (context, _) in &self.backbone.snapshot_selection_domains {
            for call in context.calls() {
                visit(call.procedure().artifact());
            }
        }
        for source in &self.sources {
            visit(source.spec.point().procedure().artifact());
            if let Some(entry) = source.spec.selected_entry() {
                entry.retained_artifacts(selected_artifacts.get_or_insert_with(
                    brokk_bifrost_analysis::analyzer::semantic::service::ArtifactRetentionCensus::default,
                ));
            }
        }
        if let Some(mut selected_artifacts) = selected_artifacts {
            selected_artifacts.for_each_artifact(&mut visit);
        }
        for sink in &self.backbone.sinks {
            visit(sink.spec.point().procedure().artifact());
        }
        // A pruned point may be the only reference to its materialization.
        for source in &self.pruned_sources {
            visit(source.point.procedure().artifact());
        }
        for source in &self.retained_obligations {
            visit(source.point.procedure().artifact());
        }
        for kill in &self.edge_kills {
            visit(kill.point.procedure().artifact());
            kill.carrier.for_each_retained_artifact(&mut visit);
        }
        for cause in &self.incomplete_causes {
            visit(cause.procedure().artifact());
            if let ValueFlowIncompleteCause::CallResolution { call, .. }
            | ValueFlowIncompleteCause::CallBinding { call, .. }
            | ValueFlowIncompleteCause::CallBindingCoverage { call, .. }
            | ValueFlowIncompleteCause::CallBindingPort { call, .. } = cause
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
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        heap.arc(&self.backbone, |_, heap| {
            heap.owned_slice(self.backbone.curated_call_models.as_ref());
            heap.owned_slice(self.backbone.carriers.as_ref());
            heap.owned_slice(self.backbone.carrier_keys.as_ref());
            heap.owned_slice(self.backbone.interference_shared_carriers.as_ref());
            heap.owned_slice(self.backbone.local_rules.as_ref());
            heap.owned_slice(self.backbone.call_rules.as_ref());
            heap.owned_slice(self.backbone.fallback_profiles.as_ref());
            if let Some(data) = self.backbone.closed_calls.as_deref() {
                heap.add_allocation(std::mem::size_of::<ClosedCallPlanData>());
                heap.owned_slice(data.slots.as_ref());
                heap.owned_slice(data.boundaries.as_ref());
                heap.map(&data.index);
                for lookup in data.index.values() {
                    heap.owned_slice(lookup.slots.as_ref());
                    heap.owned_slice(lookup.overwritten.as_ref());
                }
                for (_, boundary, _, _) in &data.boundaries {
                    if let Some(locator) = boundary.target_locator() {
                        heap.add(locator.retained_heap_bytes());
                    }
                }
                for (_, slots) in &data.slots {
                    if let brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Available(rows) = slots {
                        heap.owned_slice(rows.as_ref());
                        for (_, location) in rows {
                            heap.add(size_of_val(location.path().selectors()));
                        }
                    }
                }
            }
            heap.owned_slice(self.backbone.summary_location_bindings.as_ref());
            if let Some(boundaries) = &self.backbone.modeled_boundaries {
                heap.owned_slice(boundaries);
                for (_, boundary) in boundaries.iter() {
                    if let Some(locator) = boundary.target_locator() {
                        heap.add(locator.retained_heap_bytes());
                    }
                }
            }
            heap.owned_slice(self.backbone.sinks.as_ref());
            heap.owned_slice(self.backbone.snapshot_procedures.as_ref());
            heap.owned_slice(self.backbone.snapshot_selection_domains.as_ref());
            heap.add(self.backbone.classified_carriers.capacity() * (std::mem::size_of::<ValueFlowCarrier>() + 1));
            heap.add(self.backbone.excluded.capacity() * (std::mem::size_of::<DurableProcedureKey>() + 1));
            heap.add(self.backbone.entered.capacity() * (std::mem::size_of::<DurableProcedureKey>() + 1));
            heap.add(durable_procedure_keys_heap_bytes(&self.backbone.excluded));
            heap.add(durable_procedure_keys_heap_bytes(&self.backbone.entered));
            heap.owned_slice(self.backbone.binding_pairs.as_ref());
            heap.owned_slice(self.backbone.callback_entries.as_ref());
            heap.owned_slice(self.backbone.resolved_external_calls.as_ref());
            heap.owned_slice(self.backbone.collection_cell_calls.as_ref());
            heap.owned_slice(self.backbone.collection_executed_targets.as_ref());
            heap.owned_slice(self.backbone.payload_calls.as_ref());
            heap.owned_slice(self.backbone.payload_projections.as_ref());
            heap.owned_slice(self.backbone.snapshot_discoveries.as_ref());
            heap.owned_slice(self.backbone.incomplete_binding_calls.as_ref());
            heap.owned_slice(self.backbone.infeasible_points.as_ref());
            heap.map(&self.backbone.carrier_ids);
            heap.add(self.backbone.external_summaries.retained_heap_bytes());
            heap.add(self.backbone.local_rule_point_index.retained_heap_bytes());
            heap.add(self.backbone.call_rule_reverse_index.retained_heap_bytes());
            self.backbone.snapshot_completeness.retained_heap(heap);
            self.backbone.call_binding_index.retained_heap(heap);
            heap.add(self.backbone.fallback_locations.retained_heap_bytes());
            heap.hash_set(&self.backbone.call_unwritable_globals);
            for key in self.call_unwritable_global_keys() {
                heap.add(std::mem::size_of::<AbstractLocation>() + key.retained_bytes());
            }
            heap.add(self.backbone.sink_index.retained_heap_bytes());
            heap.add(self.backbone.probe_index.retained_heap_bytes());
            for model in &self.backbone.curated_call_models {
                heap.add(model.model().retained_heap_bytes());
            }
            for rule in &self.backbone.local_rules {
                heap.add(rule.proof.retained_heap_bytes());
                heap.add(rule.completeness.retained_heap_bytes());
            }
            for rule in &self.backbone.call_rules {
                heap.add(rule.proof.retained_heap_bytes());
                heap.add(rule.completeness.retained_heap_bytes());
            }
            for profile in &self.backbone.fallback_profiles {
                heap.owned_slice(profile.inputs.as_ref());
                heap.owned_slice(profile.reachable_components.as_ref());
            }
            for (_, points) in &self.backbone.infeasible_points {
                heap.owned_slice(points.as_ref());
            }
            for discovery in &self.backbone.snapshot_discoveries {
                if let SnapshotDiscovery::Refinable { calls } = discovery {
                    heap.owned_slice(calls.as_ref());
                }
            }
            for (_, path) in &self.backbone.payload_calls {
                heap.owned_slice(path.as_ref());
                for step in path.iter() {
                    match step {
                        brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Named(name) => {
                            heap.owned_slice(name.as_bytes())
                        }
                        brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Variant {
                            declaration,
                        } => heap.owned_slice(declaration.as_bytes()),
                        _ => {}
                    }
                }
            }
            for sink in &self.backbone.sinks {
                heap.owned_slice(sink.spec.dispatch_obligations());
                heap.add(sink.spec.proof().retained_heap_bytes());
                heap.add(sink.spec.completeness().retained_heap_bytes());
            }
        });
        heap.owned_slice(self.sources.as_ref());
        heap.owned_slice(self.source_key_order.as_ref());
        heap.owned_slice(self.source_lists.as_ref());
        heap.owned_slice(self.edge_kills.as_ref());
        heap.owned_slice(self.incomplete_causes.as_ref());
        heap.owned_slice(self.other_quality.causes.as_ref());
        heap.owned_slice(self.endpoint_quality.causes.as_ref());
        heap.owned_slice(self.pruned_sources.as_ref());
        heap.owned_slice(self.retained_obligations.as_ref());
        heap.arc(&self.owner, |_, _| {});
        heap.add(self.source_index.retained_heap_bytes());
        heap.add(self.edge_kill_index.retained_heap_bytes());
        for list in &self.source_lists {
            heap.owned_slice(list.as_ref());
        }
        for source in &self.sources {
            heap.owned_slice(source.spec.dispatch_obligations());
            heap.add(source.spec.proof().retained_heap_bytes());
            heap.add(source.spec.completeness().retained_heap_bytes());
            if let Some(entry) = source.spec.selected_entry() {
                entry.retained_heap(heap);
            }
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
        for key in &self.backbone.carrier_keys {
            key.retained_allocations(&mut census);
        }
        for carrier in self.backbone.carrier_ids.keys() {
            carrier.retained_artifacts(&mut census);
        }
        for source in &self.pruned_sources {
            census.locator(source.key.site());
            census.procedure(source.point.procedure());
        }
        for source in &self.sources {
            census.locator(source.spec.key().site());
            source.spec.carrier().retained_artifacts(&mut census);
            for call in source.spec.dispatch_obligations() {
                census.procedure(call.procedure());
            }
        }
        for sink in &self.backbone.sinks {
            census.locator(sink.spec.key().site());
            sink.spec.carrier().retained_artifacts(&mut census);
            for call in sink.spec.dispatch_obligations() {
                census.procedure(call.procedure());
            }
        }
        census.finish();
    }

    #[doc(hidden)]
    pub fn retained_artifacts(
        &self,
        census: &mut impl brokk_bifrost_analysis::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.procedure(&self.root);
        for procedure in &self.backbone.snapshot_procedures {
            census.procedure(procedure);
        }
        for (call, callee) in self
            .backbone
            .binding_pairs
            .iter()
            .chain(&self.backbone.callback_entries)
        {
            census.procedure(call.procedure());
            census.procedure(callee);
        }
        for call in self
            .backbone
            .resolved_external_calls
            .iter()
            .chain(&self.backbone.incomplete_binding_calls)
            .chain(&self.backbone.collection_cell_calls)
            // Index keys clone authoritative call handles. The artifact walker
            // deduplicates their shared allocation pins with the input arrays.
            .chain(self.backbone.call_binding_index.by_call.keys())
        {
            census.procedure(call.procedure());
        }
        for (call, _) in &self.backbone.payload_calls {
            census.procedure(call.procedure());
        }
        for (call, locator, _) in &self.backbone.collection_executed_targets {
            census.procedure(call.procedure());
            census.locator(locator);
        }
        for (procedure, _) in &self.backbone.payload_projections {
            census.procedure(procedure);
        }
        for carrier in self
            .backbone
            .carriers
            .iter()
            .chain(&self.backbone.classified_carriers)
            .chain(&self.backbone.call_unwritable_globals)
        {
            carrier.retained_artifacts(census);
        }
        for rule in &self.backbone.local_rules {
            census.procedure(rule.point.procedure());
        }
        for rule in &self.backbone.call_rules {
            census.context(&rule.context);
            census.procedure(rule.call.procedure());
            census.procedure(&rule.callee);
        }
        for (procedure, _) in &self.backbone.infeasible_points {
            census.procedure(procedure);
        }
        for (context, _) in &self.backbone.snapshot_selection_domains {
            census.context(context);
        }
        for profile in &self.backbone.fallback_profiles {
            census.procedure(profile.call.procedure());
        }
        for model in &self.backbone.curated_call_models {
            census.procedure(model.call().procedure());
        }
        for binding in &self.backbone.summary_location_bindings {
            census.procedure(binding.call.procedure());
        }
        for source in &self.sources {
            census.procedure(source.spec.point().procedure());
        }
        for source in &self.pruned_sources {
            census.procedure(source.point.procedure());
        }
        for source in &self.retained_obligations {
            census.procedure(source.point.procedure());
        }
        for sink in &self.backbone.sinks {
            census.procedure(sink.spec.point().procedure());
        }
        for kill in &self.edge_kills {
            census.procedure(kill.point.procedure());
            kill.carrier.retained_artifacts(census);
        }
        for discovery in &self.backbone.snapshot_discoveries {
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
            | ValueFlowIncompleteCause::CallBindingCoverage { callee, .. }
            | ValueFlowIncompleteCause::CallBindingPort { callee, .. } = cause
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
            .backbone
            .carrier_keys
            .iter()
            .map(ValueFlowCarrierKey::retained_bytes)
            .fold(0usize, usize::saturating_add);
        let local_rule_heap = self
            .backbone
            .local_rules
            .iter()
            .fold(0usize, |total, rule| {
                total
                    .saturating_add(rule.proof.retained_heap_bytes())
                    .saturating_add(rule.completeness.retained_heap_bytes())
            });
        let call_rule_heap = self.backbone.call_rules.iter().fold(0usize, |total, rule| {
            total
                .saturating_add(size_of_val(rule.context.calls()))
                .saturating_add(rule.proof.retained_heap_bytes())
                .saturating_add(rule.completeness.retained_heap_bytes())
        });
        let source_heap = self.sources.iter().fold(0usize, |total, source| {
            total
                .saturating_add(source.spec.key().retained_bytes())
                .saturating_add(size_of_val(source.spec.dispatch_obligations()))
                .saturating_add(self.backbone.carrier_keys[source.carrier.index()].retained_bytes())
                .saturating_add(source.spec.proof().retained_heap_bytes())
                .saturating_add(source.spec.completeness().retained_heap_bytes())
        });
        let sink_heap = self.backbone.sinks.iter().fold(0usize, |total, sink| {
            total
                .saturating_add(sink.spec.key().retained_bytes())
                .saturating_add(size_of_val(sink.spec.dispatch_obligations()))
                .saturating_add(self.backbone.carrier_keys[sink.carrier.index()].retained_bytes())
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
            .saturating_add(std::mem::size_of::<ValueFlowPlanBackbone>())
            .saturating_add(2 * std::mem::size_of::<usize>())
            .saturating_add(self.backbone.external_summaries.retained_heap_bytes())
            .saturating_add(size_of_val(self.backbone.curated_call_models.as_ref()))
            .saturating_add(self.backbone.modeled_boundaries.as_ref().map_or(0, |rows| {
                size_of_val(rows.as_ref()).saturating_add(rows.iter().map(|(_, boundary)| {
                    boundary.target_locator().map_or(0, |locator| locator.retained_heap_bytes())
                }).sum::<usize>())
            }))
            .saturating_add(
                self.backbone
                    .curated_call_models
                    .iter()
                    .map(|model| model.model().retained_heap_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(
                self.backbone.interference_shared_carriers.as_ref(),
            ))
            .saturating_add(size_of_val(self.backbone.carriers.as_ref()))
            // Locations own an access path in addition to the carrier enum.
            // Its stable key is a conservative structural estimate of that path.
            .saturating_add(carrier_key_bytes)
            .saturating_add(size_of_val(self.backbone.carrier_keys.as_ref()))
            .saturating_add(carrier_key_bytes)
            .saturating_add(
                self.backbone
                    .carrier_ids
                    .capacity()
                    .saturating_mul(
                        std::mem::size_of::<(ValueFlowCarrier, ValueFlowCarrierId)>()
                            .saturating_add(1),
                    )
                    // The map clones every carrier; charge the structural keys
                    // again to conservatively cover cloned locations.
                    .saturating_add(carrier_key_bytes),
            )
            .saturating_add(size_of_val(self.backbone.local_rules.as_ref()))
            .saturating_add(local_rule_heap)
            .saturating_add(self.backbone.local_rule_point_index.retained_heap_bytes())
            .saturating_add(size_of_val(self.backbone.call_rules.as_ref()))
            .saturating_add(call_rule_heap)
            .saturating_add(self.backbone.call_rule_reverse_index.retained_heap_bytes())
            .saturating_add(self.backbone.snapshot_completeness.retained_heap_bytes())
            .saturating_add(self.backbone.call_binding_index.retained_heap_bytes())
            .saturating_add(size_of_val(self.backbone.fallback_profiles.as_ref()))
            .saturating_add(
                self.backbone
                    .fallback_profiles
                    .iter()
                    .map(|profile| {
                        size_of_val(profile.inputs.as_ref())
                            .saturating_add(size_of_val(profile.reachable_components.as_ref()))
                    })
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(self.backbone.fallback_locations.retained_heap_bytes())
            .saturating_add(
                self.backbone
                    .call_unwritable_globals
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ValueFlowCarrier>().saturating_add(1)),
            )
            .saturating_add(
                self.call_unwritable_global_keys()
                    .iter()
                    .map(|key| std::mem::size_of::<AbstractLocation>() + key.retained_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(self.backbone.closed_calls.as_deref().map_or(0, |data| {
                std::mem::size_of::<ClosedCallPlanData>()
                    .saturating_add(size_of_val(data.slots.as_ref()))
                    .saturating_add(size_of_val(data.boundaries.as_ref()))
                    .saturating_add(data.index.capacity().saturating_mul(std::mem::size_of::<(CallSiteHandle, ClosedSlotLookup)>() + 1))
                    .saturating_add(data.index.values().map(|lookup| size_of_val(lookup.slots.as_ref()) + size_of_val(lookup.overwritten.as_ref())).sum::<usize>())
                    .saturating_add(data.boundaries.iter().map(|(_, boundary, _, _)| boundary.target_locator().map_or(0, |locator| locator.retained_heap_bytes())).sum::<usize>())
                    .saturating_add(data.slots.iter().map(|(_, slots)| match slots {
                        brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Available(rows) => size_of_val(rows.as_ref()).saturating_add(rows.iter().map(|(_, location)| size_of_val(location.path().selectors())).sum::<usize>()),
                        _ => 0,
                    }).sum::<usize>())
            }))
            .saturating_add(size_of_val(
                self.backbone.summary_location_bindings.as_ref(),
            ))
            .saturating_add(size_of_val(self.sources.as_ref()))
            .saturating_add(size_of_val(self.source_key_order.as_ref()))
            .saturating_add(self.source_index.retained_heap_bytes())
            .saturating_add(source_heap)
            .saturating_add(size_of_val(self.backbone.sinks.as_ref()))
            .saturating_add(self.backbone.sink_index.retained_heap_bytes())
            .saturating_add(self.backbone.probe_index.retained_heap_bytes())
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
            .saturating_add(size_of_val(self.backbone.snapshot_procedures.as_ref()))
            .saturating_add(size_of_val(self.incomplete_causes.as_ref()))
            .saturating_add(size_of_val(self.other_quality.causes.as_ref()))
            .saturating_add(size_of_val(self.endpoint_quality.causes.as_ref()))
            .saturating_add(self.backbone.classified_carriers.capacity().saturating_mul(std::mem::size_of::<ValueFlowCarrier>() + 1))
            .saturating_add(self.backbone.classified_carriers.iter().map(|carrier| carrier.stable_key().ok().map_or(0, |key| key.retained_bytes())).fold(0usize, usize::saturating_add))
            .saturating_add(size_of_val(self.pruned_sources.as_ref()))
            .saturating_add(size_of_val(self.retained_obligations.as_ref()))
            .saturating_add(self.pruned_sources.iter().map(|source| source.key.retained_bytes()).fold(0usize, usize::saturating_add))
            .saturating_add(self.backbone.excluded.capacity().saturating_mul(std::mem::size_of::<DurableProcedureKey>() + 1))
            .saturating_add(self.backbone.entered.capacity().saturating_mul(std::mem::size_of::<DurableProcedureKey>() + 1))
            .saturating_add(durable_procedure_keys_heap_bytes(&self.backbone.excluded))
            .saturating_add(durable_procedure_keys_heap_bytes(&self.backbone.entered))
            .saturating_add(size_of_val(
                self.backbone.snapshot_selection_domains.as_ref(),
            ))
            .saturating_add(
                self.backbone
                    .snapshot_selection_domains
                    .iter()
                    .map(|(context, _)| size_of_val(context.calls()))
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.backbone.binding_pairs.as_ref()))
            .saturating_add(size_of_val(self.backbone.callback_entries.as_ref()))
            .saturating_add(size_of_val(self.backbone.resolved_external_calls.as_ref()))
            .saturating_add(size_of_val(self.backbone.collection_cell_calls.as_ref()))
            .saturating_add(size_of_val(self.backbone.collection_executed_targets.as_ref()))
            .saturating_add(self.backbone.collection_executed_targets.iter().map(|(_, locator, _)| locator.retained_heap_bytes()).sum::<usize>())
            .saturating_add(size_of_val(self.backbone.payload_projections.as_ref()))
            .saturating_add(size_of_val(self.backbone.payload_calls.as_ref()))
            .saturating_add(
                self.backbone
                    .payload_calls
                    .iter()
                    .map(|(_, path)| {
                        size_of_val(path.as_ref()).saturating_add(
                            path.iter()
                                .map(|step| match step {
                                    brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Named(
                                        name,
                                    ) => name.len(),
                                    brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Variant {
                                        declaration,
                                    } => declaration.len(),
                                    brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Tuple(_)
                                    | brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Element => {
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

    #[doc(hidden)]
    pub const fn observer_limit(&self) -> usize {
        self.observer_limit
    }

    /// Install complete external semantic summaries used before the configured
    /// fallback profile. The set owns its content-addressed validity identity,
    /// so changing a model partitions value-flow and downstream taint caches.
    pub fn with_external_summaries(
        mut self,
        summaries: ExternalSemanticSummarySet,
    ) -> Result<Self, ValueFlowPlanError> {
        validate_external_summaries(&summaries, &self.root, self.unmodeled_call_behavior)?;
        if self.backbone.external_summaries != summaries
            && summaries.all_summaries().any(|summary| {
                summary.transfers().iter().any(|transfer| {
                    matches!(
                        transfer.exit().port().root(),
                        SummaryPort::Receiver | SummaryPort::Parameter(_)
                    )
                })
            })
        {
            return Err(ValueFlowPlanError::WriteSummaryRequiresBoundaryReceipts);
        }
        if has_endpoint_projections(&summaries) {
            return Err(ValueFlowPlanError::ProjectedSummaryRequiresAdmission);
        }
        self.endpoint_projections = false;
        if self.backbone.external_summaries != summaries {
            // The setter has no per-call discovery receipts. A different model
            // epoch cannot reuse the old occurrence-to-boundary evidence.
            let backbone = Arc::make_mut(&mut self.backbone);
            backbone.modeled_boundaries = None;
            if let Some(data) = backbone.closed_calls.as_mut() {
                if data.slots.is_empty() {
                    backbone.closed_calls = None;
                } else {
                    data.boundaries = Box::default();
                }
            }
        }
        let backbone = Arc::make_mut(&mut self.backbone);
        for index in 0..backbone.collection_executed_targets.len() {
            let entries = &backbone.collection_executed_targets;
            let unique = (index == 0
                || compare_calls(&entries[index - 1].0, &entries[index].0) != Ordering::Equal)
                && (index + 1 == entries.len()
                    || compare_calls(&entries[index].0, &entries[index + 1].0) != Ordering::Equal);
            let available = unique
                && summaries
                    .summary_for_call_target(
                        &entries[index].0,
                        ExternalSummaryCallSlot::Executed,
                        &entries[index].1,
                    )
                    .is_some();
            backbone.collection_executed_targets[index].2 = available;
        }
        backbone.external_summaries = summaries;
        Ok(self)
    }

    pub fn external_summaries(&self) -> &ExternalSemanticSummarySet {
        &self.backbone.external_summaries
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
            validate_mount(model.call().procedure(), mount)?;
            if model
                .call()
                .procedure()
                .semantics()
                .call_site(model.call().id())
                .is_none()
            {
                return Err(ValueFlowPlanError::StaleCallModel);
            }
        }
        models.extend(self.backbone.curated_call_models.iter().cloned());
        models.sort_by(|left, right| compare_calls(left.call(), right.call()));
        if models
            .windows(2)
            .any(|pair| pair[0].call() == pair[1].call())
        {
            return Err(ValueFlowPlanError::DuplicateCallModel);
        }
        Arc::make_mut(&mut self.backbone).curated_call_models = models.into_boxed_slice();
        Ok(self
            .with_refreshed_entered()
            .with_refreshed_endpoint_quality())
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
            validate_mount(binding.call().procedure(), mount)?;
            if !matches!(
                binding.port(),
                SummaryPort::Capture(_) | SummaryPort::Heap(_)
            ) {
                return Err(ValueFlowPlanError::InvalidSummaryLocationPort);
            }
        }
        bindings.sort_by(|left, right| {
            compare_calls(left.call(), right.call()).then_with(|| left.port().cmp(right.port()))
        });
        if bindings
            .windows(2)
            .any(|pair| pair[0].call() == pair[1].call() && pair[0].port() == pair[1].port())
        {
            return Err(ValueFlowPlanError::DuplicateSummaryLocationBinding);
        }
        // Preserve internal unavailable-receiver markers while replacing the
        // caller-supplied heap/capture bindings, as this setter always did.
        let mut bound = self
            .backbone
            .summary_location_bindings
            .iter()
            .filter(|binding| binding.port == SummaryPort::Receiver)
            .cloned()
            .collect::<Vec<_>>();
        for binding in bindings {
            bound.push(BoundSummaryLocationBinding {
                call: binding.call().clone(),
                port: binding.port().clone(),
                carrier: Some(
                    self.carrier_id(binding.carrier())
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
        Arc::make_mut(&mut self.backbone).summary_location_bindings = bound.into_boxed_slice();
        Ok(self)
    }

    /// Keep every returned closure's captured environment connected across the
    /// call that returned it.
    ///
    /// The capture carrier is keyed by closure and slot, so every activation of
    /// the producing call shares it: a closure returned by one call and a
    /// closure returned by another call of the same factory meet in one
    /// carrier. The rule therefore keeps every real flow (it over-approximates)
    /// but cannot prove that the invoked closure is the instance whose
    /// environment received the value. This plan has no per-activation
    /// identity, so every such rule is unproven: findings through it are
    /// possible, never definite. Coverage stays complete because no flow is
    /// dropped. Composition reaches the same answer when its execution
    /// certificate lacks an equal invoked instance and binding.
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
            validate_mount(row.producer().procedure(), mount)?;
            if row
                .producer()
                .procedure()
                .semantics()
                .call_site(row.producer().id())
                .is_none()
            {
                return Err(ValueFlowPlanError::StaleReturnedCallable);
            }
        }
        rows.sort_by(|left, right| {
            compare_calls(left.producer(), right.producer())
                .then_with(|| compare_procedures(left.producer_callee(), right.producer_callee()))
                .then_with(|| compare_procedures(left.closure(), right.closure()))
                .then_with(|| left.captures().cmp(right.captures()))
        });
        rows.dedup();
        let mut bound = Vec::new();
        for row in rows {
            for slot in row.captures().iter() {
                let port = ProcedurePortHandle::capture(row.closure().clone(), *slot)
                    .expect("a returned closure names its own capture slots");
                let carrier = ValueFlowCarrier::Port(port);
                let Some(id) = self.carrier_id_for_key(&carrier.stable_key()?) else {
                    continue;
                };
                bound.push((row.producer().clone(), row.producer_callee().clone(), id));
            }
        }
        if self.backbone.call_rules.len().saturating_add(bound.len()) > MAX_VALUE_FLOW_RELATIONS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let mut rules =
            std::mem::take(&mut Arc::make_mut(&mut self.backbone).call_rules).into_vec();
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
                    proof: ProofStatus::Unproven(
                        "capture hop has no equal invoked instance and binding".into(),
                    ),
                    completeness: EvidenceCompleteness::Complete,
                }),
        );
        rules.sort_by(compare_call_rules);
        merge_duplicate_call_rules(&mut rules);
        Arc::make_mut(&mut self.backbone).call_rule_reverse_index =
            build_call_rule_reverse_index(&rules);
        Arc::make_mut(&mut self.backbone).call_rules = rules.into_boxed_slice();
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
        if self.backbone.local_rules.len().saturating_add(rules.len()) > MAX_VALUE_FLOW_RELATIONS {
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        let mount = self.root.artifact().key().mount();
        let mut bound = Vec::with_capacity(rules.len());
        for rule in rules {
            validate_event(rule.point(), rule.source(), mount)?;
            validate_event(rule.point(), rule.target(), mount)?;
            bound.push(LocalFlowRule {
                point: rule.point().clone(),
                event_index: u32::MAX,
                kind: ValueFlowRelationKind::LanguageDefined,
                transfer: None,
                source: self
                    .carrier_id(rule.source())
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                target: self
                    .carrier_id(rule.target())
                    .ok_or(ValueFlowPlanError::MissingCarrier)?,
                proof: rule.proof().clone(),
                completeness: rule.completeness().clone(),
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
        let mut incomplete_causes = self.other_quality.causes.into_vec();
        for rule in &bound {
            let evidence_complete = matches!(rule.proof, ProofStatus::Proven)
                && matches!(rule.completeness, EvidenceCompleteness::Complete);
            if !evidence_complete {
                let cause = ValueFlowIncompleteCause::LocalRuleEvidence {
                    point: rule.point.clone(),
                };
                self.other_quality
                    .late_first
                    .get_or_insert_with(|| cause.clone());
                incomplete_causes.push(cause);
            }
            self.other_quality.non_snapshot_complete &= evidence_complete;
            self.other_quality.discovery_complete &= evidence_complete;
            self.other_quality.structural_complete &= evidence_complete;
        }
        self.other_quality.causes = canonical_incomplete_causes(incomplete_causes);
        self = self.with_refreshed_endpoint_quality();
        let mut local_rules =
            std::mem::take(&mut Arc::make_mut(&mut self.backbone).local_rules).into_vec();
        local_rules.extend(bound);
        local_rules.sort_by(compare_local_rules);
        mark_same_event_joins(&mut local_rules);
        let carrier_components =
            build_carrier_components(self.backbone.carriers.len(), &local_rules);
        if let Some(data) = self.backbone.closed_calls.as_deref() {
            let index = build_closed_slot_index(
                &data.slots,
                &self.backbone.carrier_ids,
                &self.backbone.carriers,
                &carrier_components,
                Some(&data.index),
            );
            Arc::make_mut(&mut self.backbone)
                .closed_calls
                .as_mut()
                .unwrap()
                .index = index;
        }
        Arc::make_mut(&mut self.backbone).fallback_locations = build_fallback_location_index(
            &self.backbone.carriers,
            &self.backbone.carrier_ids,
            &carrier_components,
            &self.backbone.call_unwritable_globals,
        );
        Arc::make_mut(&mut self.backbone).fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&self.root)
                .chain(self.backbone.snapshot_procedures.iter())
                .collect::<Vec<_>>(),
            &self.backbone.carrier_ids,
            &carrier_components,
        )
        .into_boxed_slice();
        Arc::make_mut(&mut self.backbone).local_rule_point_index =
            build_local_rule_point_index(&local_rules);
        Arc::make_mut(&mut self.backbone).local_rules = local_rules.into_boxed_slice();
        // The fallback state above was derived from exactly these rules.
        Arc::make_mut(&mut self.backbone).rules_sliced = false;
        Ok(self)
    }

    pub fn carriers(&self) -> &[ValueFlowCarrier] {
        &self.backbone.carriers
    }

    pub fn carrier(&self, id: ValueFlowCarrierId) -> Option<&ValueFlowCarrier> {
        self.backbone.carriers.get(id.index())
    }

    pub fn carrier_key(&self, id: ValueFlowCarrierId) -> Option<&ValueFlowCarrierKey> {
        self.backbone.carrier_keys.get(id.index())
    }

    /// Stable keys in the same dense-ID order as [`Self::carriers`].
    #[doc(hidden)]
    pub fn carrier_keys(&self) -> &[ValueFlowCarrierKey] {
        &self.backbone.carrier_keys
    }

    /// Stable carriers that an interprocedural call can seed at this callee's
    /// summary entry. These are usually formal ports, but an exact structured
    /// call binding can also seed a callee location projected from the caller.
    /// Root summaries begin with Zero and need no carrier row.
    #[doc(hidden)]
    pub fn summary_entry_carriers_by_procedure(
        &self,
    ) -> HashMap<ProcedureHandle, Box<[ValueFlowCarrierKey]>> {
        let mut by_procedure = HashMap::<ProcedureHandle, Vec<ValueFlowCarrierKey>>::default();
        for rule in self
            .backbone
            .call_rules
            .iter()
            .filter(|rule| rule.kind == CallFlowRuleKind::Call)
        {
            by_procedure
                .entry(rule.callee.clone())
                .or_default()
                .push(self.backbone.carrier_keys[rule.target.index()].clone());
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

    #[doc(hidden)]
    pub fn carrier_id_for_key(&self, key: &ValueFlowCarrierKey) -> Option<ValueFlowCarrierId> {
        self.backbone
            .carrier_keys
            .binary_search(key)
            .ok()
            .and_then(|index| ValueFlowCarrierId::try_from_index(index).ok())
    }

    #[doc(hidden)]
    pub fn sink_id_for_key(&self, key: &super::ValueFlowEventKey) -> Option<ValueFlowSinkId> {
        event_key_index(&self.backbone.sinks, key, |sink| sink.spec.key())
            .map(|index| self.backbone.sinks[index].id)
    }

    #[doc(hidden)]
    pub fn source_id_for_key(&self, key: &super::ValueFlowEventKey) -> Option<ValueFlowSourceId> {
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

    #[doc(hidden)]
    pub fn has_same_propagation_semantics(&self, other: &Self) -> bool {
        self.canonical_propagation_input() == other.canonical_propagation_input()
    }

    fn canonical_propagation_input(&self) -> CanonicalInput {
        let mut input = CanonicalInput::default();
        StablePropagationInput(self).write_stable_input(&mut input);
        input
    }

    /// Canonical point content for stable taint binding descriptors.
    #[doc(hidden)]
    pub fn stable_program_point_digest(point: &ProgramPointHandle) -> StableDigest {
        stable_point_digest(point)
    }

    /// Runtime owner isolation remains separate from the stable semantic ID.
    /// These handle comparisons protect executable artifacts and retained rows.
    #[doc(hidden)]
    pub fn has_same_executable_owners(&self, other: &Self) -> bool {
        same_propagation_configuration(self, other)
            && same_local_rules(self, other)
            && same_call_rules(self, other)
            && same_summary_location_bindings(self, other)
            && same_conditional_source_specs(self, other)
            && self.backbone.resolved_external_calls == other.backbone.resolved_external_calls
            && self.backbone.collection_cell_calls == other.backbone.collection_cell_calls
            && self.backbone.collection_executed_targets
                == other.backbone.collection_executed_targets
            && self.backbone.payload_calls == other.backbone.payload_calls
            && self.backbone.payload_projections == other.backbone.payload_projections
    }

    /// Compare immutable inputs through stable source keys. A caller may keep
    /// the old plan and its matching facts on equality; it must never interpret
    /// an old source ID through the rebuilt plan's coordinates.
    #[doc(hidden)]
    pub fn has_same_inputs(&self, other: &Self) -> bool {
        same_plan_structure(self, other) && same_keyed_source_specs(self, other)
    }

    #[doc(hidden)]
    pub fn has_same_non_source_inputs(&self, other: &Self) -> bool {
        same_plan_input_structure(self, other)
    }

    #[doc(hidden)]
    pub fn has_same_source_input(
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

    fn activation_probe_coordinates_match(
        &self,
        sources: &[ValueFlowSourceSpec],
        source_lists: &ValueFlowSourceLists,
    ) -> bool {
        // Probe lists belong to the frozen sinks. Source-only overlays keep
        // their coordinates; general refinement rebinds changed coordinates.
        let mut checked_lists = HashSet::default();
        for sink in &self.backbone.sinks {
            if let Some((list, _)) = sink.spec.conditional_activation()
                && checked_lists.insert(list)
            {
                let Some(ids) = source_lists.get_checked(list) else {
                    return false;
                };
                if ids.is_empty()
                    || ids.iter().any(|id| id.index() >= sources.len())
                    || !ids.iter().map(|id| sources[id.index()].key()).eq(self
                        .source_list(list)
                        .iter()
                        .map(|id| self.sources[id.index()].spec.key()))
                {
                    return false;
                }
            }
        }
        true
    }

    fn overlay_observations(
        &self,
        sources: &[BoundValueFlowSource],
    ) -> (Box<[PrunedSource]>, Box<[RetainedObligation]>) {
        // Snapshot relevance is monotone in its roots. An outside carrier keeps
        // prior observations as bounded, non-supersedable obligations so model
        // changes can reclassify them on every refresh.
        if sources.iter().all(|source| {
            self.backbone
                .classified_carriers
                .contains(source.spec.carrier())
        }) {
            return (
                pruned_without_live_sources(&self.pruned_sources, sources),
                self.retained_obligations.clone(),
            );
        }
        let mut obligations = self.retained_obligations.to_vec();
        obligations.extend(self.pruned_sources.iter().map(|source| RetainedObligation {
            point: source.point.clone(),
            evidence_complete: source.evidence_complete,
        }));
        obligations.extend(self.sources.iter().map(|source| RetainedObligation {
            point: source.spec.point().clone(),
            evidence_complete: matches!(source.spec.proof(), ProofStatus::Proven)
                && matches!(source.spec.completeness(), EvidenceCompleteness::Complete),
        }));
        (Box::default(), canonical_obligations(obligations))
    }

    /// Replace only source observations on the same frozen carrier/rule universe.
    /// Callers predeclare potential carriers before discovery; admitting a new
    /// carrier here would change capture transport and invalidate that discovery.
    pub(crate) fn with_replaced_sources_and_edge_kills_shared(
        &self,
        sources: ValueFlowSources,
        mut edge_kills: Vec<ValueFlowEdgeKillSpec>,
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
        for source in &sources {
            validate_event(source.point(), source.carrier(), mount)?;
        }
        validate_source_lists(&sources, &edge_kills, &source_lists)?;
        if !self.activation_probe_coordinates_match(&sources, &source_lists) {
            return Err(ValueFlowPlanError::InvalidSourceActivation);
        }
        edge_kills.sort_by(|left, right| compare_edge_kills(left, right, &sources, &source_lists));
        edge_kills.dedup();
        for kill in &edge_kills {
            validate_event(&kill.point, &kill.carrier, mount)?;
            if !successor_edge_exists(&kill.point, kill.target, kill.kind) {
                return Err(ValueFlowPlanError::InvalidEdgeKill);
            }
        }
        let edge_kill_index = build_edge_kill_index(&edge_kills, &self.backbone.carrier_ids)?;
        let sources = sources
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                Ok(BoundValueFlowSource {
                    id: ValueFlowSourceId::try_from_index(index)
                        .map_err(|_| ValueFlowPlanError::SourceIdOverflow)?,
                    carrier: *self
                        .backbone
                        .carrier_ids
                        .get(spec.carrier())
                        .ok_or(ValueFlowPlanError::MissingCarrier)?,
                    activation_triggers: spec.activation_triggers(),
                    spec,
                })
            })
            .collect::<Result<Vec<_>, ValueFlowPlanError>>()?;
        let source_index = build_observation_index(&sources, |source| ObservationKey {
            point: source.spec.point().clone(),
            phase: source.spec.phase(),
        });
        let (pruned_sources, retained_obligations) = self.overlay_observations(&sources);
        Ok(Self {
            observer_limit: self.observer_limit,
            guard_projection_mode: self.guard_projection_mode,
            backbone: Arc::clone(&self.backbone),
            root: self.root.clone(),
            unmodeled_call_behavior: self.unmodeled_call_behavior,
            endpoint_projections: self.endpoint_projections,
            contextual_bindings: self.contextual_bindings,
            source_key_order: source_key_order(&sources),
            sources: sources.into_boxed_slice(),
            source_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            discovery_status: self.discovery_status,
            other_quality: self.other_quality.clone(),
            endpoint_quality: self.endpoint_quality.clone(),
            pruned_sources,
            retained_obligations,
            first_incomplete_cause: self.first_incomplete_cause.clone(),
            incomplete_causes: self.incomplete_causes.clone(),
            non_snapshot_discovery_complete: self.non_snapshot_discovery_complete,
            endpoint_discovery_complete: self.endpoint_discovery_complete,
            ambiguous_dispatch: self.ambiguous_dispatch,
            discovery_complete: self.discovery_complete,
            structural_discovery_complete: self.structural_discovery_complete,
            owner: Arc::new(()),
        }
        .with_refreshed_endpoint_quality())
    }

    /// Rebind source observations and source-selective edge kills after a
    /// refinement pass. Retained snapshots, call bindings, sinks, models, and
    /// call behavior remain the same; only demand observations and their
    /// source IDs are replaced. Reassigning every carrier through the stable
    /// key index keeps IDs valid when refinement introduces a new carrier.
    #[doc(hidden)]
    pub fn with_replaced_sources_and_edge_kills(
        &self,
        sources: ValueFlowSources,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
        uncertain_field_stores: &HashSet<(ProgramPointHandle, u32)>,
        descriptor_field_stores: &HashSet<(ProgramPointHandle, u32)>,
    ) -> Result<Self, ValueFlowPlanError> {
        // A sliced backbone keeps the full rule set's fallback state, which a
        // refinement recomputes from the retained rules; only the rebuild
        // path does that, so sliced plans always take it.
        if !self.backbone.rules_sliced
            && uncertain_field_stores.is_empty()
            && descriptor_field_stores.is_empty()
            && self.activation_probe_coordinates_match(&sources.specs, &sources.lists)
            && sources
                .specs
                .iter()
                .all(|source| self.backbone.carrier_ids.contains_key(source.carrier()))
            && edge_kills
                .iter()
                .all(|kill| self.backbone.carrier_ids.contains_key(&kill.carrier))
        {
            return self.with_replaced_sources_and_edge_kills_shared(sources, edge_kills);
        }
        self.rebuild_sources_and_edge_kills(
            sources,
            edge_kills,
            uncertain_field_stores,
            descriptor_field_stores,
        )
    }

    fn rebuild_sources_and_edge_kills(
        &self,
        sources: ValueFlowSources,
        mut edge_kills: Vec<ValueFlowEdgeKillSpec>,
        uncertain_field_stores: &HashSet<(ProgramPointHandle, u32)>,
        descriptor_field_stores: &HashSet<(ProgramPointHandle, u32)>,
    ) -> Result<Self, ValueFlowPlanError> {
        let ValueFlowSources {
            specs: sources,
            lists: mut source_lists,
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
            if !successor_edge_exists(&kill.point, kill.target, kill.kind) {
                return Err(ValueFlowPlanError::InvalidEdgeKill);
            }
        }

        let mut carrier_candidates = self.backbone.carriers.to_vec();
        carrier_candidates.extend(sources.iter().map(|source| source.carrier().clone()));
        carrier_candidates.extend(edge_kills.iter().map(|kill| kill.carrier.clone()));
        let CarrierIndex {
            carriers,
            carrier_keys,
            carrier_ids,
        } = assign_carrier_ids(carrier_candidates, MAX_VALUE_FLOW_CARRIERS)?;
        let remap = |id: ValueFlowCarrierId| {
            carrier_ids
                .get(&self.backbone.carriers[id.index()])
                .copied()
                .ok_or(ValueFlowPlanError::MissingCarrier)
        };

        let mut local_rules = self.backbone.local_rules.to_vec();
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
        let mut call_rules = self.backbone.call_rules.to_vec();
        for rule in &mut call_rules {
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        let mut summary_location_bindings = self.backbone.summary_location_bindings.to_vec();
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
        let mut bound_sinks = self.backbone.sinks.to_vec();
        for sink in &mut bound_sinks {
            sink.carrier = remap(sink.carrier)?;
        }
        if bound_sinks
            .iter()
            .any(|sink| sink.spec.conditional_activation().is_some())
        {
            let ids_by_key = bound_sources
                .iter()
                .map(|source| (source.spec.key(), source.id))
                .collect::<HashMap<_, _>>();
            let mut rebound_lists = HashMap::default();
            for sink in &mut bound_sinks {
                let Some((old_list, ending)) = sink.spec.conditional_activation() else {
                    continue;
                };
                let list = if let Some(list) = rebound_lists.get(&old_list) {
                    *list
                } else {
                    // A rebuild can change both source and list insertion IDs.
                    // The frozen probe names source events, not those coordinates.
                    let ids = self
                        .source_list(old_list)
                        .iter()
                        .map(|id| {
                            ids_by_key
                                .get(self.sources[id.index()].spec.key())
                                .copied()
                                .ok_or(ValueFlowPlanError::InvalidSourceActivation)
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    let list = source_lists.intern(ids);
                    rebound_lists.insert(old_list, list);
                    list
                };
                sink.spec = sink.spec.clone().at_conditional_activation(list, ending);
            }
        }

        let carrier_components = build_carrier_components(carriers.len(), &local_rules);
        let fallback_locations = build_fallback_location_index(
            &carriers,
            &carrier_ids,
            &carrier_components,
            &self.backbone.call_unwritable_globals,
        );
        let fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&self.root)
                .chain(self.backbone.snapshot_procedures.iter())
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
        let probe_index = build_probe_index(&bound_sinks);
        let sink_index = build_observation_index(&bound_sinks, |sink| ObservationKey {
            point: sink.spec.point().clone(),
            phase: sink.spec.phase(),
        });

        let (pruned_sources, retained_obligations) = self.overlay_observations(&bound_sources);
        Ok(Self {
            observer_limit: self.observer_limit,
            guard_projection_mode: self.guard_projection_mode,
            backbone: Arc::new(ValueFlowPlanBackbone {
                external_summaries: self.backbone.external_summaries.clone(),
                curated_call_models: self.backbone.curated_call_models.clone(),
                modeled_boundaries: self.backbone.modeled_boundaries.clone(),
                closed_calls: self.backbone.rebuild_closed_calls(
                    &carrier_ids,
                    &carriers,
                    &carrier_components,
                ),
                interference_shared_carriers: interference_shared_carriers(&carriers),
                carriers: carriers.into_boxed_slice(),
                carrier_keys: carrier_keys.into_boxed_slice(),
                carrier_ids,
                local_rules: local_rules.into_boxed_slice(),
                local_rule_point_index,
                call_rules: call_rules.into_boxed_slice(),
                call_rule_reverse_index,
                fallback_profiles: fallback_profiles.into_boxed_slice(),
                fallback_locations,
                call_unwritable_globals: self.backbone.call_unwritable_globals.clone(),
                has_exact_calls: self.backbone.has_exact_calls,
                summary_location_bindings: summary_location_bindings.into_boxed_slice(),
                sinks: bound_sinks.into_boxed_slice(),
                sink_index,
                probe_index,
                rules_sliced: false,
                infeasible_points: self.backbone.infeasible_points.clone(),
                snapshot_procedures: self.backbone.snapshot_procedures.clone(),
                classified_carriers: self.backbone.classified_carriers.clone(),
                excluded: self.backbone.excluded.clone(),
                entered: self.backbone.entered.clone(),
                binding_pairs: self.backbone.binding_pairs.clone(),
                callback_entries: self.backbone.callback_entries.clone(),
                resolved_external_calls: self.backbone.resolved_external_calls.clone(),
                collection_cell_calls: self.backbone.collection_cell_calls.clone(),
                collection_executed_targets: self.backbone.collection_executed_targets.clone(),
                payload_calls: self.backbone.payload_calls.clone(),
                payload_projections: self.backbone.payload_projections.clone(),
                call_binding_index: CallBindingIndex::new(
                    &self.backbone.binding_pairs,
                    &self.backbone.incomplete_binding_calls,
                ),
                snapshot_discoveries: self.backbone.snapshot_discoveries.clone(),
                snapshot_completeness: SnapshotCompletenessIndex::new(
                    &self.backbone.snapshot_procedures,
                    &self.backbone.snapshot_discoveries,
                ),
                snapshot_selection_domains: self.backbone.snapshot_selection_domains.clone(),
                incomplete_binding_calls: self.backbone.incomplete_binding_calls.clone(),
            }),
            root: self.root.clone(),
            unmodeled_call_behavior: self.unmodeled_call_behavior,
            endpoint_projections: self.endpoint_projections,
            contextual_bindings: self.contextual_bindings,
            source_key_order: source_key_order(&bound_sources),
            sources: bound_sources.into_boxed_slice(),
            source_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            discovery_status: self.discovery_status,
            other_quality: self.other_quality.clone(),
            endpoint_quality: self.endpoint_quality.clone(),
            pruned_sources,
            retained_obligations,
            first_incomplete_cause: self.first_incomplete_cause.clone(),
            incomplete_causes: self.incomplete_causes.clone(),
            non_snapshot_discovery_complete: self.non_snapshot_discovery_complete,
            endpoint_discovery_complete: self.endpoint_discovery_complete,
            ambiguous_dispatch: self.ambiguous_dispatch,
            discovery_complete: self.discovery_complete,
            structural_discovery_complete: self.structural_discovery_complete,
            owner: Arc::new(()),
        }
        .with_refreshed_endpoint_quality())
    }

    fn same_snapshot_selection_domain(&self, other: &Self) -> bool {
        self.backbone.snapshot_procedures == other.backbone.snapshot_procedures
            && self.backbone.snapshot_selection_domains == other.backbone.snapshot_selection_domains
            && self.backbone.snapshot_discoveries == other.backbone.snapshot_discoveries
    }

    // An exclusion is a proof on which endpoint coverage can rely; sharing a
    // batch must not discard another plan's proof.
    fn same_entry_exclusions(&self, other: &Self) -> bool {
        self.backbone.excluded == other.backbone.excluded
    }

    /// Partition already propagation-checked plans by actual snapshot domain
    /// and exact overlapping observations. First-compatible placement is stable
    /// in caller order. Each group's maps retain every member's observations;
    /// compatibility with the first member alone is not transitive.
    #[doc(hidden)]
    pub fn partition_observation_compatibility(plans: &[&Self]) -> Vec<Vec<usize>> {
        Self::partition_observation_compatibility_with_sink_limit(plans, usize::MAX)
    }

    /// Partition while reserving space for observations owned by the caller.
    #[doc(hidden)]
    pub fn partition_observation_compatibility_with_sink_limit(
        plans: &[&Self],
        max_sinks: usize,
    ) -> Vec<Vec<usize>> {
        struct Group<'a> {
            members: Vec<usize>,
            sources: HashMap<&'a ValueFlowEventKey, (&'a ValueFlowPlan, &'a ValueFlowSourceSpec)>,
            sinks: HashMap<&'a ValueFlowEventKey, (&'a ValueFlowPlan, &'a ValueFlowSinkSpec)>,
        }
        let mut groups: Vec<Group<'_>> = Vec::new();
        let trigger_lists = TriggerListEquality::default();
        for (index, plan) in plans.iter().copied().enumerate() {
            let compatible = groups.iter().position(|group| {
                // Retained observations belong to their original plan; batching
                // plans carrying these obligations with other plans is unsupported.
                plan.pruned_sources.is_empty()
                    && plan.retained_obligations.is_empty()
                    && plans[group.members[0]].pruned_sources.is_empty()
                    && plans[group.members[0]].retained_obligations.is_empty()
                    && plans[group.members[0]].same_snapshot_selection_domain(plan)
                    && plans[group.members[0]].same_entry_exclusions(plan)
                    && group.sinks.len().saturating_add(
                        plan.backbone
                            .sinks
                            .iter()
                            .filter(|sink| !group.sinks.contains_key(sink.spec.key()))
                            .count(),
                    ) <= max_sinks
                    && plan.sources.iter().all(|source| {
                        group
                            .sources
                            .get(source.spec.key())
                            .is_none_or(|(owner, existing)| {
                                same_source_spec(owner, existing, plan, &source.spec)
                            })
                    })
                    && plan.backbone.sinks.iter().all(|sink| {
                        group
                            .sinks
                            .get(sink.spec.key())
                            .is_none_or(|(owner, existing)| {
                                same_sink_spec(owner, existing, plan, &sink.spec, &trigger_lists)
                            })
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
            for sink in &plan.backbone.sinks {
                group
                    .sinks
                    .entry(sink.spec.key())
                    .or_insert((plan, &sink.spec));
            }
        }
        groups.into_iter().map(|group| group.members).collect()
    }

    /// Union endpoint observations from transfer-compatible plans and rebind
    /// their dense carrier/source/sink IDs once. This is the only supported
    /// path for sharing propagation across different policy demand sets.
    #[doc(hidden)]
    pub fn union_observations(plans: &[&Self]) -> Result<Self, ValueFlowPlanError> {
        let first = plans.first().ok_or(ValueFlowPlanError::MissingCarrier)?;
        if (plans.len() > 1
            && plans.iter().any(|plan| {
                !plan.pruned_sources.is_empty() || !plan.retained_obligations.is_empty()
            }))
            || plans.iter().skip(1).any(|plan| {
                !first.has_same_propagation_semantics(plan)
                    || !first.has_same_executable_owners(plan)
                    || !first.same_snapshot_selection_domain(plan)
                    || !first.same_entry_exclusions(plan)
            })
        {
            return Err(ValueFlowPlanError::IncompatibleObservationUnion);
        }

        debug_assert!(
            plans
                .iter()
                .all(|plan| plan.backbone.entered == first.backbone.entered)
        );
        let CarrierIndex {
            carriers,
            carrier_keys,
            carrier_ids,
        } = assign_carrier_ids(
            plans
                .iter()
                .flat_map(|plan| plan.backbone.carriers.iter().cloned())
                .collect(),
            MAX_VALUE_FLOW_CARRIERS,
        )?;
        let remap = |id: ValueFlowCarrierId| {
            carrier_ids
                .get(&first.backbone.carriers[id.index()])
                .copied()
                .ok_or(ValueFlowPlanError::MissingCarrier)
        };
        let mut local_rules = first.backbone.local_rules.to_vec();
        for rule in &mut local_rules {
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        let mut call_rules = first.backbone.call_rules.to_vec();
        for rule in &mut call_rules {
            rule.source = remap(rule.source)?;
            rule.target = remap(rule.target)?;
        }
        let mut summary_location_bindings = first.backbone.summary_location_bindings.to_vec();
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
        let mut sink_specs = Vec::new();
        for plan in plans {
            // Each member's distinct trigger list is remapped once.
            let mut remapped_lists =
                HashMap::<ValueFlowSourceListId, ValueFlowSourceListId>::default();
            for sink in &plan.backbone.sinks {
                let mut spec = sink.spec.clone();
                if let Some((list, edge)) = spec.conditional_activation() {
                    let list = *remapped_lists.entry(list).or_insert_with(|| {
                        source_lists.intern(
                            plan.source_list(list)
                                .iter()
                                .map(|id| ids_by_key[plan.sources[id.index()].spec.key()])
                                .collect(),
                        )
                    });
                    spec = spec.at_conditional_activation(list, edge);
                }
                sink_specs.push(spec);
            }
        }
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
        let fallback_locations = build_fallback_location_index(
            &carriers,
            &carrier_ids,
            &carrier_components,
            &first.backbone.call_unwritable_globals,
        );
        let fallback_profiles = build_call_fallback_profiles(
            std::iter::once(&first.root)
                .chain(first.backbone.snapshot_procedures.iter())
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
        let probe_index = build_probe_index(&sinks);
        let sink_index = build_observation_index(&sinks, |sink| ObservationKey {
            point: sink.spec.point().clone(),
            phase: sink.spec.phase(),
        });

        Ok(Self {
            observer_limit: first.observer_limit,
            guard_projection_mode: first.guard_projection_mode,
            backbone: Arc::new(ValueFlowPlanBackbone {
                external_summaries: first.backbone.external_summaries.clone(),
                curated_call_models: first.backbone.curated_call_models.clone(),
                modeled_boundaries: first.backbone.modeled_boundaries.clone(),
                closed_calls: first.backbone.rebuild_closed_calls(
                    &carrier_ids,
                    &carriers,
                    &carrier_components,
                ),
                interference_shared_carriers: interference_shared_carriers(&carriers),
                carriers: carriers.into_boxed_slice(),
                carrier_keys: carrier_keys.into_boxed_slice(),
                carrier_ids,
                local_rules: local_rules.into_boxed_slice(),
                local_rule_point_index,
                call_rules: call_rules.into_boxed_slice(),
                call_rule_reverse_index,
                fallback_profiles: fallback_profiles.into_boxed_slice(),
                fallback_locations,
                call_unwritable_globals: first.backbone.call_unwritable_globals.clone(),
                has_exact_calls: first.backbone.has_exact_calls,
                summary_location_bindings: summary_location_bindings.into_boxed_slice(),
                sinks: sinks.into_boxed_slice(),
                sink_index,
                probe_index,
                rules_sliced: false,
                infeasible_points: first.backbone.infeasible_points.clone(),
                snapshot_procedures: first.backbone.snapshot_procedures.clone(),
                classified_carriers: plans
                    .iter()
                    .flat_map(|plan| plan.backbone.classified_carriers.iter().cloned())
                    .collect(),
                excluded: first.backbone.excluded.clone(),
                entered: first.backbone.entered.clone(),
                binding_pairs: first.backbone.binding_pairs.clone(),
                callback_entries: first.backbone.callback_entries.clone(),
                resolved_external_calls: first.backbone.resolved_external_calls.clone(),
                collection_cell_calls: first.backbone.collection_cell_calls.clone(),
                collection_executed_targets: first.backbone.collection_executed_targets.clone(),
                payload_calls: first.backbone.payload_calls.clone(),
                payload_projections: first.backbone.payload_projections.clone(),
                call_binding_index: CallBindingIndex::new(
                    &first.backbone.binding_pairs,
                    &first.backbone.incomplete_binding_calls,
                ),
                snapshot_discoveries: first.backbone.snapshot_discoveries.clone(),
                snapshot_completeness: SnapshotCompletenessIndex::new(
                    &first.backbone.snapshot_procedures,
                    &first.backbone.snapshot_discoveries,
                ),
                snapshot_selection_domains: first.backbone.snapshot_selection_domains.clone(),
                // Propagation compatibility already requires this exact ledger.
                incomplete_binding_calls: first.backbone.incomplete_binding_calls.clone(),
            }),
            root: first.root.clone(),
            unmodeled_call_behavior: first.unmodeled_call_behavior,
            endpoint_projections: first.endpoint_projections,
            contextual_bindings: first.contextual_bindings,
            source_key_order: source_key_order(&sources),
            sources: sources.into_boxed_slice(),
            source_index,
            source_lists: source_lists.into_lists(),
            edge_kills: edge_kills.into_boxed_slice(),
            edge_kill_index,
            discovery_status: first.discovery_status,
            other_quality: OtherQuality {
                first: plans
                    .iter()
                    .find_map(|plan| plan.other_quality.first.clone()),
                late_first: plans
                    .iter()
                    .find_map(|plan| plan.other_quality.late_first.clone()),
                causes: canonical_incomplete_causes(
                    plans
                        .iter()
                        .flat_map(|plan| plan.other_quality.causes.iter().cloned())
                        .collect(),
                ),
                non_snapshot_complete: plans
                    .iter()
                    .all(|plan| plan.other_quality.non_snapshot_complete),
                discovery_complete: plans
                    .iter()
                    .all(|plan| plan.other_quality.discovery_complete),
                structural_complete: plans
                    .iter()
                    .all(|plan| plan.other_quality.structural_complete),
            },
            endpoint_quality: EndpointQuality::default(),
            pruned_sources: if plans.len() == 1 {
                first.pruned_sources.clone()
            } else {
                debug_assert!(plans.iter().all(|plan| plan.pruned_sources.is_empty()));
                Box::default()
            },
            retained_obligations: if plans.len() == 1 {
                first.retained_obligations.clone()
            } else {
                debug_assert!(
                    plans
                        .iter()
                        .all(|plan| plan.retained_obligations.is_empty())
                );
                Box::default()
            },
            first_incomplete_cause: plans
                .iter()
                .find_map(|plan| plan.first_incomplete_cause.clone()),
            incomplete_causes: canonical_incomplete_causes(
                plans
                    .iter()
                    .flat_map(|plan| plan.incomplete_causes.iter().cloned())
                    .collect(),
            ),
            non_snapshot_discovery_complete: plans
                .iter()
                .all(|plan| plan.non_snapshot_discovery_complete),
            endpoint_discovery_complete: plans.iter().all(|plan| plan.endpoint_discovery_complete),
            ambiguous_dispatch: plans.iter().any(|plan| plan.ambiguous_dispatch),
            discovery_complete: plans.iter().all(|plan| plan.discovery_complete),
            structural_discovery_complete: plans
                .iter()
                .all(|plan| plan.structural_discovery_complete),
            owner: Arc::new(()),
        }
        .with_refreshed_endpoint_quality())
    }

    pub fn carrier_id(&self, carrier: &ValueFlowCarrier) -> Option<ValueFlowCarrierId> {
        self.backbone.carrier_ids.get(carrier).copied().or_else(|| {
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

    #[doc(hidden)]
    pub fn owner(&self) -> &Arc<()> {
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
    /// `SummaryCalledProcedures` in `brokk_bifrost_flow_api::dataflow`. The tests that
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

    #[doc(hidden)]
    pub fn execution_result_complete<Fact>(&self, result: &SummaryDataflowResult<Fact>) -> bool {
        self.execution_result_modeled(result, SummaryProofRequirement::Derived)
    }

    /// Whether the run is complete once authored-complete external procedure
    /// summaries are accepted as closing their boundaries. A run that is already
    /// complete on derived proof also satisfies this, so callers that want the
    /// distinct `ProvenBySummary` case must additionally require
    /// `!execution_result_complete`.
    #[doc(hidden)]
    pub fn execution_result_complete_accepting_authored_summaries<Fact>(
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
            && self.backbone.incomplete_binding_calls.iter().all(|call| {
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
                .backbone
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
        if !result.closed_call_evaluation_refused().is_empty()
            && result
                .closed_call_evaluation_refused()
                .contains(&(call.clone(), context.clone()))
        {
            return false;
        }
        let mut saw_dispatch = false;
        let allocation_call =
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::allocation_call_is_dischargeable(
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
                SummaryBoundaryKind::Semantic(status)
                    if self.is_certified_call(call)
                        && matches!(
                            status,
                            SemanticInputStatus::Cancelled
                                | SemanticInputStatus::ExceededBudget { .. }
                                | SemanticInputStatus::Unsupported { .. }
                        ) =>
                {
                    return false;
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
        if matches!(
            boundary.kind(),
            SummaryBoundaryKind::Semantic(
                SemanticInputStatus::Cancelled
                    | SemanticInputStatus::ExceededBudget { .. }
                    | SemanticInputStatus::Unsupported { .. }
            )
        ) && boundary
            .origin()
            .is_some_and(|call| self.is_certified_call(call))
        {
            return false;
        }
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
            brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::allocation_call_is_dischargeable(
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
            capability:
                brokk_bifrost_analysis::analyzer::semantic::SemanticCapability::ExceptionalControlFlow,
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
            !brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::abort_paths_run_user_code(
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
        if self.curated_model_for_call(call).is_none()
            && self
                .backbone
                .closed_slot(call)
                .is_some_and(|slot| slot.projected_result_demand)
        {
            return false;
        }
        if !result.closed_call_eligible().is_empty()
            && result
                .closed_call_eligible()
                .contains(&(call.clone(), boundary.call_context().clone()))
        {
            return true;
        }
        let SummaryBoundaryKind::Dispatch(kind) = boundary.kind() else {
            return false;
        };
        if let Some((summary, actual_to_formal)) = self.external_summary_for_boundary(call, kind) {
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
        let (target, slot) = result
            .coverage()
            .boundaries()
            .iter()
            .filter(|sibling| sibling.origin() == Some(call) && sibling.call_context() == context)
            .find_map(|sibling| {
                let SummaryBoundaryKind::Dispatch(kind) = sibling.kind() else {
                    return None;
                };
                self.body_summary_target(call, kind)
            })?;
        self.authored_target_closure(call, context, target, slot)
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
        slot: ExternalSummaryCallSlot,
    ) -> Option<AuthoredArmClosure> {
        if context.was_truncated() || self.has_binding_for_call(call) {
            return None;
        }
        authored_summary_closure(
            call,
            context,
            target,
            slot,
            &self.backbone.external_summaries,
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
    #[doc(hidden)]
    pub fn certain_witness_closures<Fact>(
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
                && !self.backbone.incomplete_binding_calls.contains(call)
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
                        .external_summary_for_boundary(call, kind)
                        .is_some_and(|(summary, _)| {
                            matches!(
                                summary.key().identity().origin(),
                                SummaryOrigin::External(_)
                            )
                        })
                    {
                        let (target, slot) = self.body_summary_target(call, kind)?;
                        Some(self.authored_target_closure(call, &context, target, slot)?)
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
                    Some(target) => self.authored_target_closure(
                        call,
                        &OracleCallContext::empty(),
                        target,
                        ExternalSummaryCallSlot::Declared,
                    ),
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
    #[doc(hidden)]
    pub fn witness_arm_closures(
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
            if let Some(closure) = self.authored_target_closure(
                call,
                &OracleCallContext::empty(),
                target,
                ExternalSummaryCallSlot::Declared,
            ) && !closures.contains(&closure)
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
                    self.authored_target_closure(
                        call,
                        boundary.call_context(),
                        target,
                        ExternalSummaryCallSlot::Declared,
                    )
                })
            };
            if let Some(closure) = closure
                && !closures.iter().any(|existing: &AuthoredArmClosure| {
                    existing.call() == closure.call()
                        && existing.call_context() == closure.call_context()
                        && existing.target() == closure.target()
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
        if actual_to_formal.is_possible_runtime_target() {
            return false;
        }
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
                        !self.backbone.carriers.iter().any(|demand| {
                            demand != &self.backbone.carriers[output.index()]
                                && substitute_carrier_prefix(
                                    demand,
                                    &self.backbone.carriers[output.index()],
                                    &self.backbone.carriers[output.index()],
                                    ValueFlowPlanLimits::default().max_access_path(),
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
    #[doc(hidden)]
    pub fn procedure_flow_is_complete(&self, procedure: &ProcedureHandle) -> bool {
        self.backbone
            .snapshot_procedures
            .iter()
            .position(|candidate| candidate == procedure)
            .is_some_and(|index| {
                matches!(
                    self.backbone.snapshot_discoveries[index],
                    SnapshotDiscovery::Complete | SnapshotDiscovery::Refinable { .. }
                )
            })
    }

    #[doc(hidden)]
    pub fn has_snapshot(&self, procedure: &ProcedureHandle) -> bool {
        self.backbone
            .snapshot_procedures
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

    #[doc(hidden)]
    pub fn summary_procedures(&self) -> impl Iterator<Item = &ProcedureHandle> {
        std::iter::once(&self.root).chain(self.backbone.snapshot_procedures.iter())
    }

    /// Whether the call-to-return edge must not preserve `carrier` across
    /// `call` on `kind`, because every callee this plan binds the call to
    /// carries that global location itself through a proven, complete rule
    /// (#11031). Preserving it as well would let a fact skip the callee's
    /// stores, so `put(); clear(); run()` would still report the value `clear`
    /// overwrote. An incomplete input, an open or truncated binding set, a
    /// contextual plan, a curated replacement, or a callee that does not touch
    /// the location keeps the preserved copy.
    #[doc(hidden)]
    pub fn call_replaces_global_location(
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
        match &self.backbone.carriers[carrier.index()] {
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
        let Some(targets) = self.backbone.call_binding_index.by_call.get(call) else {
            return false;
        };
        if !targets.complete || targets.positions.is_empty() {
            return false;
        }
        for &position in &targets.positions {
            #[cfg(any(test, feature = "test-support"))]
            self.backbone
                .call_binding_index
                .target_examinations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let callee = &self.backbone.binding_pairs[position].1;
            // A binding does not close omitted callee behavior. The index
            // folds all duplicate durable inputs once; Refinable local
            // operands do not establish universal global behavior.
            if !self.backbone.snapshot_completeness.is_complete(callee) {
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

    #[doc(hidden)]
    pub fn has_binding_for_call(&self, call: &CallSiteHandle) -> bool {
        self.backbone.call_binding_index.by_call.contains_key(call)
    }

    /// Every callee this plan can enter through a concrete call binding.
    ///
    /// An unbound or open call has no pair and therefore cannot consume a
    /// reusable procedure summary. Callees may repeat when several call sites
    /// bind the same procedure; consumers that only test existence can stop at
    /// the first match without allocating a deduplication index.
    #[doc(hidden)]
    pub fn bound_callees(&self) -> impl Iterator<Item = &ProcedureHandle> {
        self.backbone.binding_pairs.iter().map(|(_, callee)| callee)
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
    #[doc(hidden)]
    pub fn bound_callees_of<'plan>(
        &'plan self,
        procedure: &'plan ProcedureHandle,
    ) -> impl Iterator<Item = &'plan ProcedureHandle> {
        self.backbone
            .binding_pairs
            .iter()
            .filter(move |(call, _)| call.procedure() == procedure)
            .map(|(_, callee)| callee)
    }

    #[doc(hidden)]
    pub fn carrier_summary_identities(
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
        for rule in &self.backbone.local_rules {
            builders
                .entry(rule.point.procedure().clone())
                .or_default()
                .local_rules
                .push(ValueFlowLocalSummaryRule {
                    point: rule.point.id(),
                    event_index: rule.event_index,
                    kind: rule.kind,
                    transfer: rule.transfer,
                    source: self.backbone.carrier_keys[rule.source.index()].clone(),
                    target: self.backbone.carrier_keys[rule.target.index()].clone(),
                    proof: rule.proof.clone(),
                    completeness: rule.completeness.clone(),
                    policy_local: rule.policy_local,
                    strong_update: rule.strong_update,
                    direct_cell_overwrite: rule.direct_cell_overwrite,
                    joins_same_event_alternative: rule.joins_same_event_alternative,
                });
        }
        for rule in &self.backbone.call_rules {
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
                    source: self.backbone.carrier_keys[rule.source.index()].clone(),
                    target: self.backbone.carrier_keys[rule.target.index()].clone(),
                    proof: rule.proof.clone(),
                    completeness: rule.completeness.clone(),
                });
        }
        for model in &self.backbone.curated_call_models {
            builders
                .entry(model.call().procedure().clone())
                .or_default()
                .curated_models
                .push(ValueFlowCuratedModelSummaryRule {
                    call: model.call().id(),
                    model: model.model().fingerprint(),
                });
        }
        let mut fallback_component_identities =
            HashMap::<(usize, ProcedureHandle), StableDigest>::default();
        for profile in &self.backbone.fallback_profiles {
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
                                &self.backbone.fallback_locations,
                                &self.backbone.carrier_keys,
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
                        .map(|carrier| self.backbone.carrier_keys[carrier.index()].clone())
                        .collect(),
                    // Dense union-find roots are plan-local. Each digest names
                    // the exact stable location set the component exposes.
                    reachable_components: reachable_components.into_boxed_slice(),
                    normal_output: profile
                        .normal_output
                        .map(|carrier| self.backbone.carrier_keys[carrier.index()].clone()),
                    exceptional_output: profile
                        .exceptional_output
                        .map(|carrier| self.backbone.carrier_keys[carrier.index()].clone()),
                });
        }
        for binding in &self.backbone.summary_location_bindings {
            builders
                .entry(binding.call.procedure().clone())
                .or_default()
                .location_bindings
                .push(ValueFlowLocationBindingSummaryRule {
                    call: binding.call.id(),
                    port: binding.port.clone(),
                    carrier: binding
                        .carrier
                        .map(|carrier| self.backbone.carrier_keys[carrier.index()].clone()),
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
                    carrier: self.backbone.carrier_keys[source.carrier.index()].clone(),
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
                .backbone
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
                    call_to_return: kill.call_to_return,
                    carrier: self.backbone.carrier_keys[carrier.index()].clone(),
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
                    let locations = &self.backbone.fallback_locations;
                    let key =
                        |id: &ValueFlowCarrierId| self.backbone.carrier_keys[id.index()].clone();
                    locations
                        .bounded_globals
                        .iter()
                        .map(|id| (key(id), true))
                        .chain(
                            locations
                                .read_only_globals
                                .iter()
                                .map(|id| (key(id), false)),
                        )
                        .collect()
                };
                let payload_projection = self
                    .backbone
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

    #[doc(hidden)]
    pub fn carrier_summary_identity_total_rows(&self) -> usize {
        self.backbone
            .local_rules
            .len()
            .saturating_add(self.backbone.call_rules.len())
            .saturating_add(self.backbone.curated_call_models.len())
            .saturating_add(self.backbone.summary_location_bindings.len())
            .saturating_add(
                self.sources
                    .iter()
                    .filter(|source| source.spec.activation_triggers().is_some())
                    .count(),
            )
            .saturating_add(self.edge_kills.len())
            .saturating_add(self.backbone.fallback_profiles.iter().fold(
                0usize,
                |total, profile| {
                    total
                        .saturating_add(1)
                        .saturating_add(profile.inputs.len())
                        .saturating_add(profile.reachable_components.len())
                        .saturating_add(usize::from(profile.normal_output.is_some()))
                        .saturating_add(usize::from(profile.exceptional_output.is_some()))
                },
            ))
            .saturating_add(self.fallback_component_identity_work_rows())
            .saturating_add(self.backbone.fallback_locations.bounded_globals.len())
            .saturating_add(self.backbone.fallback_locations.read_only_globals.len())
    }

    fn fallback_component_identity_work_rows(&self) -> usize {
        self.fallback_component_identity_work_rows_for(
            self.backbone.fallback_profiles.iter().flat_map(|profile| {
                profile
                    .reachable_components
                    .iter()
                    .map(|component| (*component, profile.call.procedure().clone()))
            }),
        )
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
                    self.backbone
                        .fallback_locations
                        .by_component
                        .get(&component)
                        .map_or(0, Vec::len),
                )
            })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fallback_component_identity_rows_of(&self, procedure: &ProcedureHandle) -> usize {
        self.fallback_component_identity_work_rows_for(
            self.fallback_component_ordinals_for(procedure)
                .map(|component| (component, procedure.clone())),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fallback_reachable_location_count_of(&self, procedure: &ProcedureHandle) -> usize {
        let components = self
            .fallback_component_ordinals_for(procedure)
            .collect::<HashSet<_>>();
        components.into_iter().fold(0usize, |total, component| {
            total.saturating_add(
                self.backbone
                    .fallback_locations
                    .by_component
                    .get(&component)
                    .map_or(0, Vec::len),
            )
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn fallback_component_ordinals_of(&self, procedure: &ProcedureHandle) -> Vec<usize> {
        self.fallback_component_ordinals_for(procedure).collect()
    }

    #[cfg(any(test, feature = "test-support"))]
    fn fallback_component_ordinals_for<'a>(
        &'a self,
        procedure: &'a ProcedureHandle,
    ) -> impl Iterator<Item = usize> + 'a {
        self.backbone
            .fallback_profiles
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
            let call_handle = procedure
                .call_site_handle(call.id)
                .expect("call row belongs to procedure");
            if let Some((locator, _)) = self.collection_executed_target(&call_handle) {
                fingerprints.extend(
                    self.backbone
                        .external_summaries
                        .fingerprint_for_call_target(
                            &call_handle,
                            ExternalSummaryCallSlot::Executed,
                            locator,
                        ),
                );
            }
            let targets: &[CallableTarget] = match &call.declared_targets {
                CallableTargetResolution::Proven(target) => std::slice::from_ref(target),
                CallableTargetResolution::Ambiguous(targets)
                | CallableTargetResolution::Unproven(targets)
                | CallableTargetResolution::ExceededBudget(targets) => targets,
                CallableTargetResolution::Unknown | CallableTargetResolution::Unsupported => {
                    return vec![self.backbone.external_summaries.fingerprint()].into_boxed_slice();
                }
            };
            fingerprints.extend(targets.iter().filter_map(|target| {
                match target {
                    CallableTarget::Local(_) => None,
                    // An artifact descriptor has not selected an executable body
                    // or a locator-keyed summary yet. Keep the whole summary set
                    // in the validity key until demand materialization binds it.
                    CallableTarget::Artifact(_) => {
                        Some(self.backbone.external_summaries.fingerprint())
                    }
                    CallableTarget::Unmaterialized(locator) | CallableTarget::External(locator) => {
                        self.backbone
                            .external_summaries
                            .fingerprint_for_call_target(
                                &call_handle,
                                ExternalSummaryCallSlot::Declared,
                                locator,
                            )
                    }
                }
            }));
        }
        fingerprints.sort_unstable();
        fingerprints.dedup();
        fingerprints.into_boxed_slice()
    }

    #[doc(hidden)]
    pub fn is_call_input(&self, call: &CallSiteHandle, carrier: ValueFlowCarrierId) -> bool {
        let Some(profile) = self.fallback_profile(call) else {
            return false;
        };
        profile.inputs.binary_search(&carrier).is_ok()
            || self
                .backbone
                .fallback_locations
                .bounded_globals
                .binary_search(&carrier)
                .is_ok()
            || self
                .backbone
                .fallback_locations
                .read_only_globals
                .binary_search(&carrier)
                .is_ok()
            || self
                .backbone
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

    /// The carriers a transfer out of `call` can read in the caller, apart from
    /// abstract locations.
    ///
    /// This names every slot a binding, an authored or curated model, a closed
    /// call or the unmodeled fallback can take an input from, whichever of them
    /// a given edge applies. A model can name a result slot as an input: the
    /// receiver of an external constructor is its result.
    #[doc(hidden)]
    pub fn call_read_carriers<'a>(
        &'a self,
        call: &'a CallSiteHandle,
    ) -> impl Iterator<Item = ValueFlowCarrierId> + 'a {
        let row = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .expect("a call-site handle names a live call");
        let slots = std::iter::once(row.callee)
            .chain(row.receiver)
            .chain(row.arguments.iter().map(|argument| argument.value))
            .chain(row.normal_result_values())
            .chain(row.thrown)
            .filter_map(|value| {
                let value = call
                    .procedure()
                    .value_handle(value)
                    .expect("a call slot names a live value");
                self.carrier_id(&ValueFlowCarrier::for_value(value))
            });
        let rules = &self.backbone.call_rules;
        let first_rule = rules.partition_point(|rule| compare_calls(&rule.call, call).is_lt());
        let bound = rules[first_rule..]
            .iter()
            .take_while(move |rule| &rule.call == call)
            .filter(|rule| rule.kind == CallFlowRuleKind::Call)
            .map(|rule| rule.source);
        let bindings = &self.backbone.summary_location_bindings;
        let first_binding =
            bindings.partition_point(|binding| compare_calls(&binding.call, call).is_lt());
        let located = bindings[first_binding..]
            .iter()
            .take_while(move |binding| &binding.call == call)
            .filter_map(|binding| binding.carrier);
        slots.chain(bound).chain(located)
    }

    /// The callee carriers that return edges read at a callee's exits.
    #[doc(hidden)]
    pub fn return_rule_sources(&self) -> impl Iterator<Item = &ValueFlowCarrier> {
        self.backbone
            .call_rules
            .iter()
            .filter(|rule| rule.kind != CallFlowRuleKind::Call)
            .map(|rule| &self.backbone.carriers[rule.source.index()])
    }

    /// The bound external summary that closes one dispatch boundary, with its
    /// actual-to-formal mapping.
    pub fn external_summary_for_boundary(
        &self,
        call: &CallSiteHandle,
        boundary: &DispatchBoundaryKind,
    ) -> Option<(&SemanticProcedureSummary, SummaryCallBinding<'_>)> {
        let (target, slot) = self.body_summary_target(call, boundary)?;
        let (summary, shape) = self
            .backbone
            .external_summaries
            .summary_for_call_target(call, slot, target)?;
        let binding = SummaryCallBinding::new(target, shape);
        if binding.is_possible_runtime_target() && self.curated_model_for_call(call).is_some() {
            return None;
        }
        Some((summary, binding))
    }

    fn body_summary_target<'a>(
        &'a self,
        call: &CallSiteHandle,
        boundary: &'a DispatchBoundaryKind,
    ) -> Option<(&'a SemanticLocator, ExternalSummaryCallSlot)> {
        let declared = Self::authored_dispatch_target(boundary)?;
        if self.is_collection_cell_call(call)
            && let Some((locator, _)) = self.collection_executed_target(call)
        {
            Some((locator, ExternalSummaryCallSlot::Executed))
        } else {
            Some((declared, ExternalSummaryCallSlot::Declared))
        }
    }

    /// Call-scoped implicit receiver summaries. A step is never inferred from
    /// the final target's locator, which can be shared by adjusted and direct calls.
    pub fn receiver_adjustment_summaries<'a>(
        &'a self,
        call: &CallSiteHandle,
    ) -> impl Iterator<Item = &'a SemanticProcedureSummary> + 'a {
        self.backbone
            .external_summaries
            .receiver_adjustments_for_call(call)
            .iter()
            .map(move |step| {
                self.backbone
                    .external_summaries
                    .summary_for(&step.summary_locator())
                    .expect("the summary set validates every admitted adjustment")
            })
    }

    pub fn curated_model_for_call(&self, call: &CallSiteHandle) -> Option<&CuratedCallModel> {
        self.backbone
            .curated_call_models
            .binary_search_by(|candidate| compare_calls(candidate.call(), call))
            .ok()
            .map(|index| self.backbone.curated_call_models[index].model())
    }

    /// Enumerate all curated-model paths reaching a receiver or parameter
    /// output, including paths composed through sibling model ports.
    #[doc(hidden)]
    pub fn curated_write_candidates(
        &self,
    ) -> Result<Vec<BoundModeledWriteCandidate>, ValueFlowPlanError> {
        if !self.backbone.curated_call_models.iter().any(|model| {
            model.model().transfers().iter().any(|transfer| {
                matches!(
                    transfer.exit().port().root(),
                    SummaryPort::Receiver | SummaryPort::Parameter(_)
                )
            })
        }) {
            return Ok(Vec::new());
        }
        let mut candidates = Vec::new();
        let proof = WritebackProofIndex::new(self);
        let mut projections = None;
        for model in &self.backbone.curated_call_models {
            if !model.model().transfers().iter().any(|transfer| {
                matches!(
                    transfer.exit().port().root(),
                    SummaryPort::Receiver | SummaryPort::Parameter(_)
                )
            }) {
                continue;
            }
            if self.endpoint_projections && projections.is_none() {
                projections = Some(WriteProjectionIndex::new(self));
            }
            self.collect_modeled_write_candidates(
                model.call(),
                model.model().transfers(),
                model.model().effects(),
                SummaryCallBinding::default(),
                true,
                &proof,
                projections.as_ref(),
                &mut candidates,
            )?;
        }
        Ok(candidates)
    }

    /// Enumerate summary writes for each captured dispatch boundary. When a
    /// caller installs summaries without occurrence receipts, every summary is
    /// conservatively considered at every mounted call, subject to admission.
    #[doc(hidden)]
    pub fn external_write_candidates(
        &self,
    ) -> Result<Vec<BoundModeledWriteCandidate>, ValueFlowPlanError> {
        if !self
            .backbone
            .external_summaries
            .all_summaries()
            .any(|summary| {
                summary.transfers().iter().any(|transfer| {
                    matches!(
                        transfer.exit().port().root(),
                        SummaryPort::Receiver | SummaryPort::Parameter(_)
                    )
                })
            })
        {
            return Ok(Vec::new());
        }
        // The setter cannot install write summaries without occurrence receipts.
        // Only captured call/boundary pairs can select a summary in this plan.
        let Some(boundaries) = &self.backbone.modeled_boundaries else {
            return Ok(Vec::new());
        };
        let proof = WritebackProofIndex::new(self);
        let mut candidates = Vec::new();
        let mut projections = None;
        for (call, boundary) in boundaries {
            let Some((summary, mapping)) = self.external_summary_for_boundary(call, boundary)
            else {
                continue;
            };
            if !summary.transfers().iter().any(|transfer| {
                matches!(
                    transfer.exit().port().root(),
                    SummaryPort::Receiver | SummaryPort::Parameter(_)
                )
            }) {
                continue;
            }
            if self.is_exact_class_residual(call, boundary) {
                continue;
            }
            let complete = !mapping.is_possible_runtime_target()
                && summary.completeness().is_complete()
                && (matches!(
                    summary.key().identity().origin(),
                    SummaryOrigin::External(_)
                ) && self
                    .body_summary_target(call, boundary)
                    .is_some_and(|(target, slot)| {
                        self.authored_target_closure(
                            call,
                            &OracleCallContext::empty(),
                            target,
                            slot,
                        )
                        .is_some()
                    })
                    || summary
                        .transfers()
                        .iter()
                        .all(|transfer| summary_evidence_is_proven_complete(transfer.evidence())));
            if self.endpoint_projections && projections.is_none() {
                projections = Some(WriteProjectionIndex::new(self));
            }
            self.collect_modeled_write_candidates(
                call,
                summary.transfers(),
                if mapping.is_possible_runtime_target() {
                    &[]
                } else {
                    summary.effects()
                },
                mapping,
                complete,
                &proof,
                projections.as_ref(),
                &mut candidates,
            )?;
        }
        Ok(candidates)
    }

    /// Bind each call's transfer graph once. Every possible starting carrier
    /// is a bound transfer input, including its retained projections.
    #[allow(clippy::too_many_arguments)]
    fn collect_modeled_write_candidates<'a>(
        &'a self,
        call: &CallSiteHandle,
        transfers: &'a [SummaryTransfer],
        effects: &'a [SummaryEffect],
        mapping: SummaryCallBinding<'_>,
        complete: bool,
        proof: &WritebackProofIndex<'_>,
        projections: Option<&WriteProjectionIndex>,
        candidates: &mut Vec<BoundModeledWriteCandidate>,
    ) -> Result<(), ValueFlowPlanError> {
        // Match the live boundary's receiver-adjustment admission before
        // observing a modeled write; bind each adjustment only once too.
        let mut adjustments = Vec::new();
        for summary in self.receiver_adjustment_summaries(call) {
            let adjustment = SummaryCallBinding::receiver_adjustment();
            let receiver = self.summary_port_carrier(call, &SummaryPort::Receiver, adjustment);
            let (graph, complete) = self
                .bind_modeled_transfers(
                    call,
                    IcfgEdgeKind::CallToNormalContinuation,
                    summary.transfers(),
                    adjustment,
                    summary.completeness().is_complete(),
                    projections,
                )
                .expect("normal boundary kind");
            adjustments.push((
                receiver,
                IndexedModeledGraph::new(graph),
                complete,
                summary.effects(),
            ));
        }
        for kind in [
            IcfgEdgeKind::CallToNormalContinuation,
            IcfgEdgeKind::CallToExceptionalContinuation,
        ] {
            let transfers = self.collection_cell_transfers(call, kind, transfers);
            if !transfers.iter().any(|transfer| {
                transfer.exit().kind()
                    == match kind {
                        IcfgEdgeKind::CallToNormalContinuation => SummaryExitKind::Normal,
                        IcfgEdgeKind::CallToExceptionalContinuation => SummaryExitKind::Exceptional,
                        _ => unreachable!(),
                    }
                    && matches!(
                        transfer.exit().port().root(),
                        SummaryPort::Receiver | SummaryPort::Parameter(_)
                    )
            }) {
                continue;
            }
            let (graph, _) = self
                .bind_modeled_transfers(call, kind, &transfers, mapping, complete, projections)
                .expect("call continuation kind");
            let graph = IndexedModeledGraph::new(graph);
            let mut inputs = graph
                .edges
                .iter()
                .map(|(source, _, _)| *source)
                .collect::<Vec<_>>();
            inputs.sort_unstable();
            inputs.dedup();
            for input in inputs {
                let admitted = adjustments
                    .iter()
                    .all(|(receiver, graph, complete, effects)| {
                        let mut applied = *receiver != Some(input);
                        let mut same = true;
                        graph.visit(
                            effects,
                            input,
                            SummaryCallBinding::receiver_adjustment(),
                            |transfer| {
                                same &=
                                    transfer.target == input && transfer.removed_labels.is_empty();
                                applied = true;
                                true
                            },
                        );
                        *complete && applied && same
                    });
                if !admitted {
                    continue;
                }
                let mut overflow = false;
                graph.visit(effects, input, mapping, |transfer| {
                    if transfer.output_port.as_ref().is_some_and(|port| {
                        matches!(
                            port.root(),
                            SummaryPort::Receiver | SummaryPort::Parameter(_)
                        )
                    }) {
                        if candidates.len() >= MAX_VALUE_FLOW_RELATIONS {
                            overflow = true;
                            return false;
                        }
                        let writeback_proven = !mapping.is_possible_runtime_target()
                            && proof.proven(
                                call,
                                transfer.target,
                                transfer
                                    .output_port
                                    .as_ref()
                                    .expect("selected write has a port"),
                                kind,
                            );
                        candidates.push(BoundModeledWriteCandidate {
                            call: call.clone(),
                            input,
                            transfer,
                            writeback_proven,
                            kind,
                        });
                    }
                    true
                });
                if overflow {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
            }
        }
        Ok(())
    }

    fn closed_call_slots_for(&self, call: &CallSiteHandle) -> Option<&[(u32, AbstractLocation)]> {
        use brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots;
        let index = self
            .backbone
            .closed_call_slots()
            .binary_search_by(|(candidate, _)| compare_calls(candidate, call))
            .ok()?;
        match &self.backbone.closed_call_slots()[index].1 {
            ClosedCallSlots::Available(slots) => Some(slots),
            ClosedCallSlots::Unavailable | ClosedCallSlots::PolicySuppressed { .. } => None,
        }
    }

    fn closed_slot_carrier(&self, call: &CallSiteHandle, slot: u32) -> Option<ValueFlowCarrierId> {
        let slots = &self.backbone.closed_slot(call)?.slots;
        slots
            .binary_search_by_key(&slot, |(index, _)| *index)
            .ok()
            .map(|position| slots[position].1)
    }

    /// The producer's call disposition proves its result is normal-only,
    /// independently of whether its value-transfer certificate is usable.
    pub fn is_certified_call(&self, call: &CallSiteHandle) -> bool {
        call.procedure()
            .semantics()
            .certified_call(call.id())
            .is_some()
    }

    /// Whether this carrier is the normal result of this exact call.
    pub fn is_call_normal_result_carrier(
        &self,
        call: &CallSiteHandle,
        carrier: ValueFlowCarrierId,
    ) -> bool {
        call.procedure()
            .semantics()
            .call_site(call.id())
            .and_then(|row| row.result)
            .and_then(|value| call.procedure().value_handle(value))
            .and_then(|value| self.carrier_id(&ValueFlowCarrier::for_value(value)))
            == Some(carrier)
    }

    /// The certificate is applicable only when every call-owned cell and port
    /// has a retained binding. Otherwise leave all ordinary fallback in place.
    pub fn has_bound_closed_call(&self, call: &CallSiteHandle) -> bool {
        use brokk_bifrost_analysis::analyzer::semantic::{
            CallContinuationKind, ClosedCallInput, ClosedCallOutput, closed_call_transfer,
        };
        if !self.receiver_storage_is_available(call) {
            return false;
        }
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            return false;
        };
        if self.closed_call_slots_for(call).is_none() {
            return false;
        }
        let Some(transfer) = closed_call_transfer(
            call.procedure().semantics().certified_call(call.id()),
            CallContinuationKind::Normal,
        ) else {
            return false;
        };
        let value_carrier = |value| {
            call.procedure()
                .value_handle(value)
                .and_then(|value| self.carrier_id(&ValueFlowCarrier::for_value(value)))
        };
        if row.receiver.and_then(value_carrier).is_none()
            || row.result.and_then(value_carrier).is_none()
            || row.thrown.and_then(value_carrier).is_none()
        {
            return false;
        }
        transfer
            .overwritten_slots
            .iter()
            .all(|slot| self.closed_slot_carrier(call, *slot).is_some())
            && transfer.edges.iter().all(|edge| {
                let from = match edge.from {
                    ClosedCallInput::Argument(index) => row
                        .arguments
                        .get(index as usize)
                        .and_then(|arg| value_carrier(arg.value)),
                    ClosedCallInput::ReceiverSlot(slot) => self.closed_slot_carrier(call, slot),
                };
                let to = match edge.to {
                    ClosedCallOutput::ReceiverSlot(slot) => self.closed_slot_carrier(call, slot),
                    ClosedCallOutput::Result => row.result.and_then(value_carrier),
                };
                from.is_some() && to.is_some()
            })
    }

    /// A curated replacement keeps its existing precedence. An unavailable
    /// binding or a caller conversion that may run user code also leaves the
    /// ordinary call in charge.
    pub fn closed_call_eligible(
        &self,
        call: &CallSiteHandle,
        caller_conversion_may_run_user_code: bool,
    ) -> bool {
        !caller_conversion_may_run_user_code
            && self
                .backbone
                .closed_slot(call)
                .is_some_and(|slot| !slot.projected_result_demand)
            && self.curated_model_for_call(call).is_none()
            && self.has_bound_closed_call(call)
    }

    /// Admit exact execution only for this call's actual materialized arms.
    /// The occurrence/model association was captured during discovery.
    pub fn closed_call_eligible_for_transfers(
        &self,
        call: &CallSiteHandle,
        transfers: &brokk_bifrost_analysis::analyzer::semantic::icfg::CallTransferSet,
    ) -> bool {
        if transfers.caller_evaluation
            != brokk_bifrost_analysis::analyzer::semantic::CallEvaluationStatus::Complete
            || !self.closed_call_eligible(call, transfers.caller_conversion_may_run_user_code)
        {
            return false;
        }
        let Some(row) = call.procedure().semantics().call_site(call.id()) else {
            return false;
        };
        if !closed_call_arms_admissible(
            row,
            call.procedure().semantics().certified_call(call.id()),
            !transfers.transfers.is_empty(),
            transfers.coverage,
            transfers
                .boundaries
                .iter()
                .map(|boundary| &boundary.dispatch),
            |boundary| {
                self.backbone
                    .external_summaries
                    .summary_for_call_boundary(call, &boundary.kind)
                    .is_some_and(|(summary, shape)| {
                        shape.authority
                            == crate::dataflow::ExternalSummaryShapeAuthority::ResolverValidated
                            && matches!(summary.origin(), SummaryOrigin::External(_))
                            && crate::semantic_summary::closed_call_may_replace_summary_flows(
                                summary,
                            )
                    })
            },
        ) {
            return false;
        }
        let range = closed_call_boundary_range(self.backbone.closed_call_boundaries(), call);
        let call_boundaries = &self.backbone.closed_call_boundaries()[range];
        transfers.boundaries.iter().all(|boundary| {
            boundary.origin == *call
                && call_boundaries
                    .iter()
                    .any(|(owner, kind, incompatible, target_shape)| {
                        owner == call
                            && *kind == boundary.dispatch.kind
                            && !incompatible
                            && *target_shape == closed_call_target_shape_key(&boundary.dispatch)
                    })
        })
    }

    /// Match the snapshot occurrence's raw producer evidence to this plan's
    /// call/model epoch. Snapshot evidence is not itself a policy decision.
    pub fn has_exact_calls(&self) -> bool {
        self.backbone.has_exact_calls
    }

    pub fn closed_call_eligible_for_snapshot(
        &self,
        call: &CallSiteHandle,
        evidence: &brokk_bifrost_analysis::analyzer::semantic::IcfgClosedCallEvidence,
    ) -> bool {
        if !evidence.caller_evaluation_complete
            || !self.closed_call_eligible(call, evidence.caller_conversion_may_run_user_code)
        {
            return false;
        }
        if !matches!(
            evidence.boundary,
            DispatchBoundaryKind::Unresolved | DispatchBoundaryKind::External(None)
        ) && !self
            .backbone
            .external_summaries
            .summary_for_call_boundary(call, &evidence.boundary)
            .is_some_and(|(summary, shape)| {
                shape.authority == crate::dataflow::ExternalSummaryShapeAuthority::ResolverValidated
                    && matches!(summary.origin(), SummaryOrigin::External(_))
                    && crate::semantic_summary::closed_call_may_replace_summary_flows(summary)
            })
        {
            return false;
        }
        let range = closed_call_boundary_range(self.backbone.closed_call_boundaries(), call);
        self.backbone.closed_call_boundaries()[range].iter().any(
            |(owner, kind, incompatible, shape)| {
                owner == call
                    && *kind == evidence.boundary
                    && !incompatible
                    && *shape == evidence.target_shape
            },
        )
    }

    pub fn closed_call_overwrites(
        &self,
        call: &CallSiteHandle,
        kind: IcfgEdgeKind,
        carrier: ValueFlowCarrierId,
        caller_conversion_may_run_user_code: bool,
        call_eligible: bool,
    ) -> bool {
        if !call_eligible
            || caller_conversion_may_run_user_code
            || kind != IcfgEdgeKind::CallToNormalContinuation
        {
            return false;
        }
        self.backbone
            .closed_slot(call)
            .is_some_and(|lookup| lookup.overwritten.binary_search(&carrier).is_ok())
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
                ValueFlowPlanLimits::default().max_access_path(),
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
                .backbone
                .summary_location_bindings
                .binary_search_by(|binding| {
                    compare_calls(&binding.call, call).then_with(|| binding.port.cmp(port))
                })
                .ok()
                .map(|index| &self.backbone.summary_location_bindings[index]);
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
    ) -> Option<brokk_bifrost_analysis::analyzer::semantic::ValueHandle> {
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
            .backbone
            .summary_location_bindings
            .binary_search_by(|binding| {
                compare_calls(&binding.call, call)
                    .then_with(|| binding.port.cmp(&SummaryPort::Receiver))
            })
            .ok()
            .is_some_and(|index| {
                self.backbone.summary_location_bindings[index]
                    .carrier
                    .is_none()
            })
    }

    pub fn is_projected_payload_call(&self, call: &CallSiteHandle) -> bool {
        self.payload_constructor_path(call).is_some()
    }

    pub fn payload_constructor_path(
        &self,
        call: &CallSiteHandle,
    ) -> Option<&brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath> {
        self.backbone
            .payload_calls
            .binary_search_by(|candidate| compare_calls(&candidate.0, call))
            .ok()
            .map(|index| &self.backbone.payload_calls[index].1)
    }

    fn is_collection_cell_call(&self, call: &CallSiteHandle) -> bool {
        self.backbone
            .collection_cell_calls
            .binary_search_by(|candidate| compare_calls(candidate, call))
            .is_ok()
            && self
                .collection_executed_target(call)
                .is_none_or(|(_, available)| available)
    }

    fn collection_executed_target(
        &self,
        call: &CallSiteHandle,
    ) -> Option<(&SemanticLocator, bool)> {
        self.backbone
            .collection_executed_targets
            .binary_search_by(|(candidate, _, _)| compare_calls(candidate, call))
            .ok()
            .map(|index| {
                let (_, locator, available) = &self.backbone.collection_executed_targets[index];
                (locator, *available)
            })
    }

    /// Whether `kind` is an override residual of a call bound to a closed
    /// container's cells (#10989).
    ///
    /// The snapshot binds a call only when its dispatch names exactly one
    /// proven external target, and its host resolves the executed member for
    /// the container's exact runtime class from the allocation's constructor,
    /// beside at most the "may select an override" arm and the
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
        self.backbone
            .resolved_external_calls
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

    #[doc(hidden)]
    #[expect(
        clippy::too_many_arguments,
        reason = "The shared boundary visitor takes each call and transfer input explicitly"
    )]
    pub fn visit_boundary_transfers(
        &self,
        call: &CallSiteHandle,
        boundary: Option<&DispatchBoundaryKind>,
        kind: IcfgEdgeKind,
        caller_conversion_may_run_user_code: bool,
        call_eligible: bool,
        input: ValueFlowCarrierId,
        mut visitor: impl FnMut(BoundBoundaryTransfer) -> bool,
    ) -> BoundaryTransferApplication {
        let closed_unavailable =
            self.is_certified_call(call) && self.curated_model_for_call(call).is_none() && {
                use brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots;
                let binding = self
                    .backbone
                    .closed_call_slots()
                    .binary_search_by(|(candidate, _)| compare_calls(candidate, call))
                    .ok()
                    .map(|index| &self.backbone.closed_call_slots()[index].1);
                !matches!(binding, Some(ClosedCallSlots::PolicySuppressed { .. }))
                    && (caller_conversion_may_run_user_code
                        || !matches!(binding, Some(ClosedCallSlots::Available(_)))
                        || self
                            .backbone
                            .closed_slot(call)
                            .is_some_and(|slot| slot.projected_result_demand))
            };
        let mark_closed_unavailable = |mut application: BoundaryTransferApplication| {
            if closed_unavailable {
                application.complete = false;
                application.abstained = true;
            }
            application
        };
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
            return mark_closed_unavailable(BoundaryTransferApplication {
                modeled: true,
                complete: !caller_conversion_may_run_user_code,
                abstained: false,
            });
        }
        if call_eligible {
            use brokk_bifrost_analysis::analyzer::semantic::{
                CallContinuationKind, ClosedCallInput, ClosedCallOutput, closed_call_transfer,
            };
            let exit = match kind {
                IcfgEdgeKind::CallToNormalContinuation => CallContinuationKind::Normal,
                IcfgEdgeKind::CallToExceptionalContinuation => CallContinuationKind::Exceptional,
                _ => {
                    return BoundaryTransferApplication {
                        modeled: false,
                        complete: false,
                        abstained: false,
                    };
                }
            };
            let row = call
                .procedure()
                .semantics()
                .call_site(call.id())
                .expect("bound call exists");
            let receiver = self
                .summary_port_carrier(call, &SummaryPort::Receiver, SummaryCallBinding::default())
                .or_else(|| {
                    row.receiver
                        .and_then(|value| call.procedure().value_handle(value))
                        .and_then(|value| self.carrier_id(&ValueFlowCarrier::for_value(value)))
                })
                .expect("receiver was bound");
            let transfer =
                closed_call_transfer(call.procedure().semantics().certified_call(call.id()), exit)
                    .expect("bound call is exact");
            let model = boundary
                .and_then(|boundary| self.external_summary_for_boundary(call, boundary))
                .map(|(summary, binding)| (summary.effects(), binding, summary.key().fingerprint()))
                .or_else(|| {
                    self.curated_model_for_call(call).map(|model| {
                        (
                            model.effects(),
                            SummaryCallBinding::default(),
                            model.fingerprint().digest(),
                        )
                    })
                });
            for edge in transfer.edges {
                let (source, policy_source) = match edge.from {
                    ClosedCallInput::Argument(index) => {
                        let value = row.arguments[index as usize].value;
                        let carrier = self
                            .carrier_id(&ValueFlowCarrier::for_value(
                                call.procedure()
                                    .value_handle(value)
                                    .expect("validated argument"),
                            ))
                            .expect("argument was bound");
                        (carrier, carrier)
                    }
                    ClosedCallInput::ReceiverSlot(slot) => (
                        self.closed_slot_carrier(call, slot)
                            .expect("slot was bound"),
                        receiver,
                    ),
                };
                if source != input {
                    continue;
                }
                let (target, policy_target) = match edge.to {
                    ClosedCallOutput::ReceiverSlot(slot) => (
                        self.closed_slot_carrier(call, slot)
                            .expect("slot was bound"),
                        receiver,
                    ),
                    ClosedCallOutput::Result => {
                        let value = call
                            .procedure()
                            .value_handle(row.result.expect("result was bound"))
                            .expect("validated result");
                        let carrier = self
                            .carrier_id(&ValueFlowCarrier::for_value(value))
                            .expect("result was bound");
                        (carrier, carrier)
                    }
                };
                let mut removed_labels = Vec::new();
                if let Some((effects, binding, _)) = model {
                    for effect in effects {
                        if !binding.admits_taint_effect(effect) {
                            continue;
                        }
                        if let SummaryEffectKey::Sanitize {
                            input: source_port,
                            output: target_port,
                            removed,
                        } = effect.key()
                            && self.summary_port_carrier(call, source_port, binding)
                                == Some(policy_source)
                            && self.summary_port_carrier(call, target_port, binding)
                                == Some(policy_target)
                        {
                            removed_labels.extend(removed.iter().cloned());
                        }
                    }
                }
                removed_labels.sort_unstable();
                removed_labels.dedup();
                if !visitor(BoundBoundaryTransfer {
                    target,
                    output_port: None,
                    policy_input: Some(policy_source),
                    policy_output: Some(policy_target),
                    model_fingerprint: model.map(|(_, _, fingerprint)| fingerprint),
                    proven_complete: true,
                    authored_complete: false,
                    removed_labels,
                }) {
                    return BoundaryTransferApplication {
                        modeled: true,
                        complete: true,
                        abstained: false,
                    };
                }
            }
            return BoundaryTransferApplication {
                modeled: true,
                complete: true,
                abstained: false,
            };
        }
        if let Some((summary, actual_to_formal)) =
            boundary.and_then(|boundary| self.external_summary_for_boundary(call, boundary))
        {
            let transfers = self.collection_cell_transfers(call, kind, summary.transfers());
            let possible = actual_to_formal.is_possible_runtime_target();
            let mut keep_visiting = true;
            let application = self.visit_modeled_transfers(
                call,
                kind,
                input,
                &transfers,
                summary.effects(),
                actual_to_formal,
                !possible
                    && summary.completeness().is_complete()
                    && !caller_conversion_may_run_user_code
                    && (matches!(
                        summary.key().identity().origin(),
                        SummaryOrigin::External(_)
                    ) && boundary
                        .and_then(|boundary| self.body_summary_target(call, boundary))
                        .is_some_and(|(target, slot)| {
                            self.authored_target_closure(
                                call,
                                &OracleCallContext::empty(),
                                target,
                                slot,
                            )
                            .is_some()
                        })
                        || summary.transfers().iter().all(|transfer| {
                            summary_evidence_is_proven_complete(transfer.evidence())
                        })),
                |mut transfer| {
                    transfer.model_fingerprint = Some(summary.key().fingerprint());
                    transfer.proven_complete &= !caller_conversion_may_run_user_code;
                    transfer.authored_complete = !possible
                        && !caller_conversion_may_run_user_code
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
                    keep_visiting = visitor(transfer);
                    keep_visiting
                },
            );
            if !possible || !keep_visiting {
                return mark_closed_unavailable(application);
            }
        }
        if let Some(model) = self.curated_model_for_call(call) {
            let transfers = self.collection_cell_transfers(call, kind, model.transfers());
            return mark_closed_unavailable(self.visit_modeled_transfers(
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
            ));
        }

        // A call this plan bound is modeled by its call/return rules; the
        // caller-side continuation edge preserves unrelated facts as identity
        // (#1952). Neither the paranoid fallback smear nor the require-model
        // abstention applies to it.
        if boundary.is_none() && self.has_binding_for_call(call) {
            return mark_closed_unavailable(BoundaryTransferApplication {
                modeled: true,
                complete: !caller_conversion_may_run_user_code,
                abstained: false,
            });
        }
        let is_input = self.is_call_input(call, input);
        if self.unmodeled_call_behavior == UnmodeledCallBehavior::Paranoid && is_input {
            self.visit_fallback_outputs(call, kind, |target| {
                visitor(BoundBoundaryTransfer {
                    target,
                    output_port: None,
                    policy_input: None,
                    policy_output: None,
                    model_fingerprint: None,
                    proven_complete: false,
                    authored_complete: false,
                    removed_labels: Vec::new(),
                })
            });
        }
        mark_closed_unavailable(BoundaryTransferApplication {
            modeled: false,
            complete: false,
            abstained: self.unmodeled_call_behavior == UnmodeledCallBehavior::RequireModel
                && is_input,
        })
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
        complete: bool,
        visitor: impl FnMut(BoundBoundaryTransfer) -> bool,
    ) -> BoundaryTransferApplication {
        let Some((carrier_bound, complete)) =
            self.bind_modeled_transfers(call, kind, transfers, actual_to_formal, complete, None)
        else {
            return BoundaryTransferApplication {
                modeled: false,
                complete: false,
                abstained: false,
            };
        };
        let admitted_effects = if actual_to_formal.is_possible_runtime_target() {
            std::borrow::Cow::Owned(
                effects
                    .iter()
                    .filter(|effect| actual_to_formal.admits_taint_effect(effect))
                    .cloned()
                    .collect::<Vec<_>>(),
            )
        } else {
            std::borrow::Cow::Borrowed(effects)
        };
        Self::emit_modeled_transfers(
            &carrier_bound,
            &admitted_effects,
            input,
            actual_to_formal,
            visitor,
        );
        BoundaryTransferApplication {
            modeled: true,
            complete,
            abstained: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_modeled_transfers<'a>(
        &'a self,
        call: &CallSiteHandle,
        kind: IcfgEdgeKind,
        transfers: &'a [SummaryTransfer],
        actual_to_formal: SummaryCallBinding<'_>,
        mut complete: bool,
        projections: Option<&WriteProjectionIndex>,
    ) -> Option<(ModeledTransferGraph<'a>, bool)> {
        let exit = match kind {
            IcfgEdgeKind::CallToNormalContinuation => SummaryExitKind::Normal,
            IcfgEdgeKind::CallToExceptionalContinuation => SummaryExitKind::Exceptional,
            _ => return None,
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
        let mut carrier_bound: ModeledTransferGraph<'a> = Vec::new();
        for transfer in transfers
            .iter()
            .filter(|transfer| transfer.exit().kind() == exit)
        {
            match self.summary_input_binding(call, transfer.input(), actual_to_formal) {
                SummaryInputBinding::Carrier(source) => {
                    match self.summary_port_carrier(call, transfer.exit().port(), actual_to_formal)
                    {
                        Some(target) => {
                            complete &= actual_to_formal.transfer_is_proven(
                                summary_evidence_is_proven_complete(transfer.evidence()),
                            );
                            carrier_bound.push((source, target, transfer));
                            if self.endpoint_projections {
                                let mut append_candidate = |candidate_id: ValueFlowCarrierId| {
                                    let candidate = &self.backbone.carriers[candidate_id.index()];
                                    if candidate_id == source {
                                        return;
                                    }
                                    // Whole-input consumption is per transfer. A
                                    // projected sibling must not inherit a tainted
                                    // aggregate manufactured from another component.
                                    if component_binding_complete
                                        && source != target
                                        && transfer.input().projection().is_none()
                                        && let (Ok(parent), ValueFlowCarrier::Location(child)) = (
                                            carrier_location(&self.backbone.carriers[source.index()], ValueFlowPlanLimits::default().max_access_path()), candidate)
                                        && brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::exact_location_covers_read(&parent, child)
                                    {
                                        carrier_bound.push((candidate_id, target, transfer));
                                    }
                                    if transfer.preserves_member_contents()
                                        && let Some(projected) = substitute_carrier_prefix(
                                            candidate,
                                            &self.backbone.carriers[source.index()],
                                            &self.backbone.carriers[target.index()],
                                            ValueFlowPlanLimits::default().max_access_path(),
                                        )
                                        .ok()
                                        .flatten()
                                        .and_then(|projected| self.carrier_id(&projected))
                                    {
                                        carrier_bound.push((candidate_id, projected, transfer));
                                    }
                                };
                                if let Some(index) = projections {
                                    for &candidate_id in
                                        index.descendants(&self.backbone.carriers[source.index()])
                                    {
                                        append_candidate(candidate_id);
                                    }
                                } else {
                                    for index in 0..self.backbone.carriers.len() {
                                        append_candidate(
                                            ValueFlowCarrierId::try_from_index(index)
                                                .expect("retained carrier IDs fit u32"),
                                        );
                                    }
                                }
                            }
                        }
                        None => complete = false,
                    }
                }
                SummaryInputBinding::VacuousConstant | SummaryInputBinding::OmittedArgument => {
                    complete &= actual_to_formal.transfer_is_proven(
                        summary_evidence_is_proven_complete(transfer.evidence()),
                    );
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

        Some((carrier_bound, complete))
    }

    fn emit_modeled_transfers(
        carrier_bound: &ModeledTransferGraph<'_>,
        effects: &[SummaryEffect],
        input: ValueFlowCarrierId,
        binding: SummaryCallBinding<'_>,
        mut visitor: impl FnMut(BoundBoundaryTransfer) -> bool,
    ) {
        let mut reached: Vec<(ValueFlowCarrierId, Vec<Box<str>>)> = vec![(input, Vec::new())];
        loop {
            let mut progressed = false;
            for (source, target, transfer) in carrier_bound {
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
        for (source, target, transfer) in carrier_bound {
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
                output_port: Some(transfer.exit().port().clone()),
                policy_input: None,
                policy_output: None,
                model_fingerprint: None,
                proven_complete: binding
                    .transfer_is_proven(summary_evidence_is_proven_complete(transfer.evidence())),
                authored_complete: false,
                removed_labels,
            }) {
                break;
            }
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
        for target in self
            .backbone
            .fallback_locations
            .bounded_globals
            .iter()
            .copied()
        {
            if !visitor(target) {
                return;
            }
        }
        for component in &profile.reachable_components {
            if let Some(targets) = self.backbone.fallback_locations.by_component.get(component) {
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
                .backbone
                .fallback_locations
                .bounded_globals
                .binary_search(&result)
                .is_ok()
                || profile.reachable_components.iter().any(|component| {
                    self.backbone
                        .fallback_locations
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
        self.backbone
            .fallback_profiles
            .binary_search_by(|profile| compare_calls(&profile.call, call))
            .ok()
            .map(|index| &self.backbone.fallback_profiles[index])
    }

    #[doc(hidden)]
    pub fn is_callee_port(&self, carrier: ValueFlowCarrierId, callee: &ProcedureHandle) -> bool {
        matches!(self.carrier(carrier), Some(ValueFlowCarrier::Port(port)) if port.procedure() == callee)
    }

    /// Whether `carrier` is the callee-owned saved value for a default
    /// argument. A default value is evaluated at definition time and cannot
    /// be reconstructed as a caller-side preimage at a call edge. The flow
    /// clients consume its entry source directly when the binding selects it.
    #[doc(hidden)]
    pub fn is_default_argument_carrier(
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
        self.backbone.sinks.get(id.index()).map(|sink| &sink.spec)
    }

    pub fn sinks(&self) -> impl ExactSizeIterator<Item = (ValueFlowSinkId, &ValueFlowSinkSpec)> {
        self.backbone.sinks.iter().map(|sink| (sink.id, &sink.spec))
    }

    /// Actual retained local and call transfer rows, excluding observations.
    pub(crate) fn retained_transfer_relation_count(&self) -> usize {
        self.backbone
            .local_rules
            .len()
            .saturating_add(self.backbone.call_rules.len())
    }

    /// Actual source-selective lifecycle and guard ending-edge rows.
    #[doc(hidden)]
    pub fn source_edge_kill_count(&self) -> usize {
        self.edge_kills.len()
    }

    /// Conservative fan-out inputs for a bounded forward estimate.
    ///
    /// The estimate counts every retained local and call transfer relation,
    /// fallback profile, and bound source once.  It is intentionally a cheap
    /// upper-bound proxy; the snapshot reachability walk supplies the graph
    /// topology separately.
    #[doc(hidden)]
    pub fn forward_transfer_fanout_estimate(&self) -> usize {
        self.retained_transfer_relation_count()
            .saturating_add(self.backbone.fallback_profiles.len())
            .saturating_add(self.sources.len())
    }

    /// Conservative fan-out inputs for a bounded backward estimate.
    ///
    /// Reverse transfer uses the same retained relations but starts from
    /// bound sinks, so sink bindings are counted independently of sources.
    #[doc(hidden)]
    pub fn backward_transfer_fanout_estimate(&self) -> usize {
        self.retained_transfer_relation_count()
            .saturating_add(self.backbone.fallback_profiles.len())
            .saturating_add(self.backbone.sinks.len())
    }

    /// Whether a constant branch condition proves this point cannot execute.
    ///
    /// Gating the three point-keyed accessors below on this is what makes the
    /// exclusion total: no source produces at the point, no sink observes
    /// there, no local rule propagates through it, and both flow clients
    /// therefore lose the fact at the dead point rather than at some later
    /// place each would have to remember to check (#2443 slice 2).
    fn point_is_infeasible(&self, point: &ProgramPointHandle) -> bool {
        self.backbone
            .infeasible_points
            .iter()
            .find(|(procedure, _)| procedure == point.procedure())
            .is_some_and(|(_, points)| points.binary_search(&point.id()).is_ok())
    }

    #[doc(hidden)]
    pub fn local_rules_at(
        &self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = &LocalFlowRule> {
        let feasible = !self.point_is_infeasible(point);
        self.backbone
            .local_rule_point_index
            .by_point
            .get(point)
            .into_iter()
            .flatten()
            .filter(move |_| feasible)
            .map(move |index| &self.backbone.local_rules[*index])
    }

    #[doc(hidden)]
    pub fn source_list(&self, id: ValueFlowSourceListId) -> &[ValueFlowSourceId] {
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

    #[doc(hidden)]
    pub fn edge_kills(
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

    #[doc(hidden)]
    pub fn edge_kill_label_sets(&self) -> impl Iterator<Item = &TaintClassSet> {
        self.edge_kills
            .iter()
            .filter_map(|kill| kill.labels.as_ref())
    }

    /// Whether any sink is a conditional-activation probe. Backward solves
    /// refuse such plans (`has_edge_kills`), so direction planning must not
    /// offer them backward either.
    #[doc(hidden)]
    pub fn has_activation_probes(&self) -> bool {
        !self.backbone.probe_index.by_point_phase.is_empty()
    }

    /// Whether the forward-only client is required because propagation
    /// depends on the incoming source identity. Conditional sources have the
    /// same restriction as source-selective edge kills, and so do activation
    /// probes: the backward client cannot reconstruct their activation from a
    /// demand alone, and would seed their carriers as ordinary sink demands.
    #[doc(hidden)]
    pub fn has_edge_kills(&self) -> bool {
        self.source_edge_kill_count() != 0
            || self.has_activation_probes()
            || self
                .sources
                .iter()
                .any(|source| source.spec.activation_triggers().is_some())
    }

    #[doc(hidden)]
    pub fn local_rule_views(
        &self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = LocalRuleView> {
        self.local_rules_at(point).map(local_rule_view)
    }

    /// Return every local rule at `point` in reverse event order. A backward
    /// client must use this when a rule's source becomes the demanded carrier,
    /// because the next preimage may be produced by a different target.
    #[doc(hidden)]
    pub fn local_rule_views_reverse_at(
        &self,
        point: &ProgramPointHandle,
    ) -> impl Iterator<Item = LocalRuleView> {
        let feasible = !self.point_is_infeasible(point);
        self.backbone
            .local_rule_point_index
            .by_point
            .get(point)
            .into_iter()
            .flatten()
            .rev()
            .filter(move |_| feasible)
            .map(move |index| local_rule_view(&self.backbone.local_rules[*index]))
    }

    #[doc(hidden)]
    pub fn has_policy_local_rule(
        &self,
        point: &ProgramPointHandle,
        source: ValueFlowCarrierId,
        target: ValueFlowCarrierId,
    ) -> bool {
        self.local_rules_at(point)
            .any(|rule| rule.policy_local && rule.source == source && rule.target == target)
    }

    #[doc(hidden)]
    pub fn has_contextual_bindings(&self) -> bool {
        self.contextual_bindings
    }

    #[doc(hidden)]
    pub fn call_rules_in_context<'a>(
        &'a self,
        call: &'a CallSiteHandle,
        callee: &'a ProcedureHandle,
        kind: CallFlowRuleKind,
        context: Option<&'a OracleCallContext>,
    ) -> impl Iterator<Item = &'a CallFlowRule> + 'a {
        let contextual = self.has_contextual_bindings();
        self.backbone.call_rules.iter().filter(move |rule| {
            &rule.call == call
                && &rule.callee == callee
                && rule.kind == kind
                && (!contextual || context == Some(&rule.context))
        })
    }

    #[doc(hidden)]
    pub fn call_targets_in_context<'a>(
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

    #[doc(hidden)]
    pub fn normal_return_targets_in_context<'a>(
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

    #[doc(hidden)]
    pub fn exceptional_return_targets_in_context<'a>(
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

    #[doc(hidden)]
    pub fn call_rules_from_source_in_context<'a>(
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
    #[doc(hidden)]
    pub fn call_rules_to_target<'a>(
        &'a self,
        call: &CallSiteHandle,
        callee: &ProcedureHandle,
        kind: CallFlowRuleKind,
        target: ValueFlowCarrierId,
    ) -> impl Iterator<Item = &'a CallFlowRule> + 'a {
        self.call_rules_to_target_in_context(call, callee, kind, target, None)
    }

    #[doc(hidden)]
    pub fn call_rules_to_target_in_context<'a>(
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
        self.backbone
            .call_rule_reverse_index
            .by_target
            .get(&key)
            .into_iter()
            .flatten()
            .map(move |index| &self.backbone.call_rules[*index])
            .filter(move |rule| !contextual || context == Some(&rule.context))
    }

    #[doc(hidden)]
    pub fn sources_at<'a>(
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

    #[doc(hidden)]
    pub fn source_bindings_at(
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
    #[doc(hidden)]
    pub fn source_carriers(
        &self,
        source: ValueFlowCarrierId,
    ) -> impl Iterator<Item = ValueFlowCarrierId> + '_ {
        let aggregate = self.source_aggregate_location(source);
        std::iter::once(source).chain(aggregate.into_iter().flat_map(move |parent| {
            self.backbone
                .carriers
                .iter()
                .enumerate()
                .filter_map(move |(index, candidate)| {
                    let id = ValueFlowCarrierId::try_from_index(index)
                        .expect("retained carrier IDs fit u32");
                    (id != source && covers_projected_child(&parent, candidate)).then_some(id)
                })
        }))
    }

    /// Whether `candidate` is one of `source_carriers(source)`, decided from
    /// the candidate alone without scanning the carrier table.
    #[doc(hidden)]
    pub fn source_carrier_covers(
        &self,
        source: ValueFlowCarrierId,
        candidate: ValueFlowCarrierId,
    ) -> bool {
        candidate == source
            || self
                .source_aggregate_location(source)
                .is_some_and(|parent| {
                    covers_projected_child(&parent, &self.backbone.carriers[candidate.index()])
                })
    }

    /// The location a source covers as an aggregate, when endpoint projections
    /// are enabled and the source carrier names one.
    fn source_aggregate_location(&self, source: ValueFlowCarrierId) -> Option<AbstractLocation> {
        self.endpoint_projections
            .then(|| {
                carrier_location(
                    &self.backbone.carriers[source.index()],
                    ValueFlowPlanLimits::default().max_access_path(),
                )
                .ok()
            })
            .flatten()
    }

    #[doc(hidden)]
    pub fn sinks_at<'a>(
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
            &self.backbone.sinks,
            self.backbone
                .sink_index
                .by_point_phase
                .get(&key)
                .map(Box::as_ref),
            feasible,
        )
    }

    /// Conditional-activation probes observed at this point and phase. A plan
    /// with no probes returns before any hash lookup, and a point with no
    /// probe entry returns before the feasibility scan.
    #[doc(hidden)]
    pub fn activation_probes_at<'a>(
        &'a self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> impl Iterator<Item = &'a BoundValueFlowSink> + 'a {
        let probes = &self.backbone.probe_index.by_point_phase;
        let positions = if probes.is_empty() {
            None
        } else {
            probes
                .get(&ObservationKey {
                    point: point.clone(),
                    phase,
                })
                .map(Box::as_ref)
        };
        // Feasibility is only worth checking once a probe entry exists.
        let feasible = positions.is_some() && !self.point_is_infeasible(point);
        indexed_entries(&self.backbone.sinks, positions, feasible)
    }

    #[doc(hidden)]
    pub fn sink_bindings_at(
        &self,
        point: &ProgramPointHandle,
        phase: ValueFlowObservationPhase,
    ) -> impl Iterator<Item = (ValueFlowSinkId, ValueFlowCarrierId)> {
        self.sinks_at(point, phase)
            .map(|sink| (sink.id, sink.carrier))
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
    struct CallLocationFixture {
        _project: crate::inline_project::BuiltInlineTestProject,
        procedures: Vec<ProcedureHandle>,
        snapshots: Vec<ValueFlowInput<ValueFlowSnapshot>>,
        bindings: Vec<CallBindings>,
    }
    fn call_location_fixture(
        source: &str,
        names: &[&str],
        edges: &[(usize, usize, usize)],
    ) -> CallLocationFixture {
        use crate::value_flow::{ValueFlowCache, ValueFlowProvider, WorkspaceValueFlowProvider};
        use brokk_bifrost_analysis::analyzer::semantic::{DispatchCandidate, DispatchResult};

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
                brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::dispatch::attach_dispatch_provenance(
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
            procedures,
            snapshots,
            bindings,
        }
    }

    use brokk_bifrost_test_macros::hardwon;
    use std::hash::Hasher;

    use crate::value_flow::ValueFlowEventKind;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CancellationToken, OracleCallContext, SemanticBudget, SemanticRequest, TransferKind,
        TransferOperation, ValueFlowOracle,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};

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
    fn ordinary_plan_omits_closed_call_data_and_retains_unavailable_identity() {
        let fixture = call_location_fixture(
            "class Holder { static int id(int x) { return x; } static int run(int x) { return id(x); } }",
            &["run"],
            &[],
        );
        let root = fixture.procedures[0].clone();
        let plan = ValueFlowPlan::with_limits_and_call_behavior(
            root.clone(),
            fixture.snapshots.clone(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            ValueFlowPlanLimits::default(),
            UnmodeledCallBehavior::default(),
        )
        .unwrap();
        assert!(!plan.has_exact_calls());
        assert!(plan.backbone.closed_calls.is_none());
        assert!(plan.backbone.closed_call_slots().is_empty());
        assert!(plan.backbone.closed_call_boundaries().is_empty());

        let call = root
            .call_site_handle(root.semantics().call_sites()[0].id)
            .unwrap();
        let mut unavailable = plan.clone();
        Arc::make_mut(&mut unavailable.backbone).closed_calls =
            Some(Box::new(ClosedCallPlanData {
                slots: vec![(
                    call.clone(),
                    brokk_bifrost_analysis::analyzer::semantic::ClosedCallSlots::Unavailable,
                )]
                .into_boxed_slice(),
                boundaries: Box::default(),
                index: HashMap::default(),
            }));
        assert!(unavailable.closed_call_slots_for(&call).is_none());
        assert_ne!(
            plan.propagation_semantics_digest(),
            unavailable.propagation_semantics_digest()
        );
        assert!(unavailable.retained_bytes() > plan.retained_bytes());
        let rebuilt = unavailable
            .backbone
            .rebuild_closed_calls(
                &unavailable.backbone.carrier_ids,
                &unavailable.backbone.carriers,
                &build_carrier_components(
                    unavailable.backbone.carriers.len(),
                    &unavailable.backbone.local_rules,
                ),
            )
            .unwrap();
        assert_eq!(
            rebuilt.slots,
            unavailable.backbone.closed_calls.as_ref().unwrap().slots
        );
        assert!(rebuilt.index.is_empty());
    }

    #[test]
    fn lexical_ownership_preserves_existing_procedure_digest_encoding() {
        use brokk_bifrost_analysis::analyzer::semantic::{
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
        crate::test_support::ensure_test_semantic_ir(&workspace);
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
        let projected = Arc::new(
            SemanticArtifact::try_lexical_ownership_projection(
                artifact.clone(),
                parts,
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
        value_flow_plan_from_language(Language::Go, "flow.go", source)
    }

    fn value_flow_plan_from_language(
        language: Language,
        path: &str,
        source: &str,
    ) -> ValueFlowPlan {
        let project = InlineTestProject::with_language(language)
            .file(path, source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file(path),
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
    // Batching must not drop the exclusion proof an endpoint's coverage relies on.
    fn observation_subgroups_preserve_entry_exclusion_proofs() {
        let plain = value_flow_plan_from_source(
            "package fixture\nfunc hidden(input string) {}\nfunc run(input string) {}\n",
        );
        let hidden = plain
            .root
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
                    == Some("hidden")
            })
            .expect("hidden procedure");
        let hidden = plain.root.artifact().procedure_handle(hidden.id()).unwrap();
        let point = hidden
            .point_handle(hidden.semantics().entry_point())
            .unwrap();
        let mut covered = plain.clone();
        Arc::make_mut(&mut covered.backbone)
            .excluded
            .insert(hidden.durable_key());
        let source = ValueFlowSourceSpec::new(
            ValueFlowEventKey::at_point(&point, 0, ValueFlowEventKind::Source).unwrap(),
            point,
            ValueFlowObservationPhase::BeforeEffects,
            ValueFlowCarrier::Port(ProcedurePortHandle::parameter(hidden.clone(), 0).unwrap()),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        );
        let covered = covered
            .with_replaced_sources_and_edge_kills(
                vec![source].into(),
                Vec::new(),
                &HashSet::default(),
                &HashSet::default(),
            )
            .unwrap();
        assert!(covered.discovery_complete());
        assert!(covered.endpoint_discovery_complete);
        assert!(plain.discovery_complete());
        let mut without_proof = covered.clone();
        Arc::make_mut(&mut without_proof.backbone).excluded.clear();
        let without_proof = without_proof.with_refreshed_endpoint_quality();
        assert!(!without_proof.discovery_complete());
        assert!(
            without_proof
                .incomplete_causes()
                .iter()
                .any(|cause| matches!(cause,
            ValueFlowIncompleteCause::UnenteredProcedure { procedure }
                if procedure.durable_key() == hidden.durable_key()))
        );
        assert!(covered.has_same_propagation_semantics(&plain));
        assert!(covered.has_same_executable_owners(&plain));
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility(&[&covered, &plain, &covered]),
            vec![vec![0, 2], vec![1]]
        );
        assert!(matches!(
            ValueFlowPlan::union_observations(&[&covered, &plain]),
            Err(ValueFlowPlanError::IncompatibleObservationUnion)
        ));
        let union = ValueFlowPlan::union_observations(&[&covered, &covered]).unwrap();
        assert!(union.discovery_complete());
        assert!(union.endpoint_discovery_complete);
        assert!(covered.discovery_complete() && plain.discovery_complete());
    }

    #[test]
    #[hardwon(
        "#22120+#22050: summary proof and curated precedence must stay local to the authorized call"
    )]
    fn issue_22120_possible_summary_proof_and_curated_precedence() {
        use crate::dataflow::{
            ExternalSummaryCompatibilityKey, ExternalSummaryContentHash, ExternalSummaryModelId,
            ExternalSummaryOrigin, ExternalSummaryTarget, ProcedureSummaryIdentity,
            ProcedureSummaryKey, SummaryBehaviorKey, SummaryCompleteness, SummaryContextKey,
            SummaryExit, SummarySchemaVersion, SummarySemanticsVersion,
        };
        use brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactKey;
        use brokk_bifrost_analysis::analyzer::semantic_model::UnmaterializedExternalSummaryCallShapeBinding;

        let mut plan = value_flow_plan_from_language(
            Language::Ruby,
            "flow.rb",
            "def run(value)\n Foo.bar(value)\n Foo.bar(value)\nend\n",
        );
        let site = &plan.root().semantics().call_sites()[0];
        let call = plan.root().call_site_handle(site.id).unwrap();
        let locator =
            brokk_bifrost_analysis::analyzer::semantic::UnmaterializedExternalTarget::new_modeled(
                "test.Owner",
                "sink",
                brokk_bifrost_analysis::analyzer::semantic::SemanticLanguage::Standard(
                    Language::Go,
                ),
                1,
                false,
            )
            .unwrap()
            .locator()
            .clone();
        let origin = ExternalSummaryOrigin::new(
            ExternalSummaryModelId::new("test.possible").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"possible"),
            1,
            true,
        )
        .unwrap();
        let internal =
            ExternalSummaryTarget::internal_summary_locator(&locator, origin.model().as_str())
                .unwrap();
        let key = plan.root().artifact().key();
        let artifact = SemanticArtifactKey::new(
            internal.mount(),
            internal.path().clone(),
            internal.language(),
            key.revision(),
            key.adapter().clone(),
            key.ir_version(),
            key.configuration(),
            key.dependencies(),
        );
        let schema = SummarySchemaVersion::CURRENT;
        let semantics = SummarySemanticsVersion::hash_bytes(b"possible");
        let context = SummaryContextKey::hash_bytes(b"possible");
        let behavior = SummaryBehaviorKey::hash_bytes(b"possible");
        let identity = ProcedureSummaryIdentity::new(
            artifact,
            internal.declaration().clone(),
            schema,
            semantics,
            context,
            behavior,
            SummaryOrigin::External(origin.clone()),
        );
        let transfer = SummaryTransfer::try_new(
            SummaryPort::Parameter(0),
            SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::NormalReturn).unwrap(),
            SummaryEvidence::proven_complete(),
        )
        .unwrap();
        let summary = SemanticProcedureSummary::try_new(
            ProcedureSummaryKey::try_new(identity, &[], None).unwrap(),
            vec![transfer],
            vec![],
            vec![],
            SummaryCompleteness::Complete,
        )
        .unwrap();
        let binding = UnmaterializedExternalSummaryCallShapeBinding {
            actual_locator: locator.clone(),
            formal_locator: locator.clone(),
            actual_to_formal: None,
            receiver_binds_first_formal: false,
            model_id: origin.model().as_str().into(),
            content: origin.content().digest(),
            contract_version: 1,
            covers_overrides: true,
            possible_runtime_target: true,
        };
        let compatibility = ExternalSummaryCompatibilityKey::new(
            schema,
            semantics,
            context,
            behavior,
            key.dependencies(),
            plan.unmodeled_call_behavior,
        );
        let set = ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
            vec![],
            vec![summary],
            vec![brokk_bifrost_flow_api::dataflow::reusable_summary::CallAuthorizedUnmaterializedSummaryBinding::for_call(&call, brokk_bifrost_flow_api::dataflow::reusable_summary::ExternalSummaryCallSlot::Declared, binding)],
            compatibility,
        )
        .unwrap();
        Arc::make_mut(&mut plan.backbone).external_summaries = set;
        assert!(
            plan.backbone
                .external_summaries
                .summary_for(&locator)
                .is_none()
        );
        let boundary = DispatchBoundaryKind::External(Some(locator));
        // Distinct call occurrences cannot use an authorization just because
        // the external target locator is the same.
        let other_site = &plan.root().semantics().call_sites()[1];
        let other_call = plan.root().call_site_handle(other_site.id).unwrap();
        assert_ne!(call, other_call);
        assert!(
            plan.external_summary_for_boundary(&other_call, &boundary)
                .is_none()
        );
        assert!(
            plan.external_summary_for_boundary(&call, &boundary)
                .unwrap()
                .1
                .is_possible_runtime_target()
        );
        let collect = |plan: &ValueFlowPlan, call: &CallSiteHandle| {
            let mut result = Vec::new();
            for input in plan
                .backbone
                .carriers
                .iter()
                .filter_map(|carrier| plan.carrier_id(carrier))
            {
                plan.visit_boundary_transfers(
                    call,
                    Some(&boundary),
                    IcfgEdgeKind::CallToNormalContinuation,
                    false,
                    false,
                    input,
                    |transfer| {
                        result.push(transfer);
                        true
                    },
                );
            }
            result
        };
        let possible = collect(&plan, &call);
        let unauthorized = collect(&plan, &other_call);
        assert!(
            unauthorized
                .iter()
                .all(|transfer| transfer.model_fingerprint.is_none()),
            "{unauthorized:?}"
        );
        assert!(
            possible
                .iter()
                .any(|transfer| transfer.model_fingerprint.is_some()),
            "the proven authored transfer ran: {possible:?}"
        );
        assert!(
            possible.iter().all(|transfer| !transfer.proven_complete),
            "{possible:?}"
        );

        let curated = CuratedCallModel::try_new(
            ExternalSummaryModelId::new("test.curated").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"curated"),
            vec![],
        )
        .unwrap();
        Arc::make_mut(&mut plan.backbone).curated_call_models =
            vec![ValueFlowCuratedCallModel::new(call.clone(), curated)].into_boxed_slice();
        assert!(plan.curated_model_for_call(&call).is_some());
        assert!(
            plan.external_summary_for_boundary(&call, &boundary)
                .is_none()
        );
        let mut curated_only = plan.clone();
        Arc::make_mut(&mut curated_only.backbone).external_summaries =
            ExternalSemanticSummarySet::try_new(vec![], compatibility).unwrap();
        assert_eq!(
            collect(&plan, &call),
            collect(&curated_only, &call),
            "curated model must select the same edges as without the possible summary"
        );
    }

    #[test]
    #[hardwon(
        "#22120: distinct formal locators selecting one authored summary must retain every call authorization"
    )]
    fn issue_22120_same_locator_snapshot_binding_is_call_scoped() {
        use crate::dataflow::{
            ExternalSummaryCompatibilityKey, SummaryBehaviorKey, SummaryContextKey,
            SummarySchemaVersion, SummarySemanticsVersion,
        };
        use crate::semantic_summary::{
            bind_snapshot_unmaterialized_procedure_summaries,
            unmaterialized_external_call_occurrences,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            OracleRelationArena, OracleRelationId, OracleRelationOwner, OracleRelationRecord,
            SemanticLanguage, UnmaterializedExternalTarget,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
            compile_source, test_snapshot_from_compiled_pack_with_evidences,
        };

        let source = br#"{
          "schema_version":16,"pack_id":"test.22120.identity","version":"1.0.0",
          "producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go",
          "compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION",
          "completeness":"complete","safety":{"generated_code_only":false,"review_required":false},
          "shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":[{
            "id":"s.sink","target":{"path":"fixture.go","symbol":"test.Owner.sink(value)","has_receiver":false,"parameter_count":1},
            "completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":[]
          }]}}] }"#;
        let pack = compile_source(SourceFormat::Json, source, &CompilerOptions::default()).unwrap();
        let snapshot = test_snapshot_from_compiled_pack_with_evidences(
            pack,
            vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            CatalogPackSourceKind::EphemeralWorkspace,
        );
        let base = value_flow_plan_from_language(
            Language::Ruby,
            "flow.rb",
            "def run(value)\n Foo.bar(value)\n Foo.bar(value)\nend\n",
        );
        let calls = base
            .root()
            .semantics()
            .call_sites()
            .iter()
            .map(|row| base.root().call_site_handle(row.id).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 2);
        let target = UnmaterializedExternalTarget::new_modeled(
            "test.Owner",
            "sink",
            SemanticLanguage::Standard(Language::Go),
            1,
            false,
        )
        .unwrap();
        let locator = target.locator().clone();
        let target = UnmaterializedExternalTarget::new_for_resolver_owned_call(
            "test.Owner",
            "sink",
            1,
            false,
            None,
            locator.clone(),
        );
        let identity_only = target.clone().with_target_identity_only();
        assert_eq!(identity_only.locator(), target.locator());
        let make_boundary = |call: &CallSiteHandle, target: UnmaterializedExternalTarget| {
            let kind = DispatchBoundaryKind::External(Some(locator.clone()));
            let record =
                OracleRelationRecord::dispatch_boundary(kind.clone(), [], OracleLimits::default())
                    .unwrap();
            let arena = OracleRelationArena::new(
                OracleRelationOwner::Dispatch(call.clone()),
                vec![record],
                OracleLimits::default(),
            )
            .unwrap();
            DispatchBoundary {
                kind,
                from_import_boundary: false,
                external_callee_identity: None,
                exact_external_target: None,
                unmaterialized_external_target: Some(target),
                executed_external_target: None,
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Partial("external body".into()),
                partial_cause: None,
                provenance: vec![arena.handle(OracleRelationId::new(0)).unwrap()]
                    .into_boxed_slice(),
            }
        };
        let a = make_boundary(&calls[0], identity_only);
        let b = make_boundary(&calls[1], target.clone());
        let same_target_a = make_boundary(&calls[0], target.clone());
        let position = brokk_bifrost_analysis::analyzer::semantic::SourcePosition::new(1, 0, 1);
        let anchor = brokk_bifrost_analysis::analyzer::semantic::SourceAnchor::new(
            brokk_bifrost_analysis::analyzer::semantic::SourceSpan::new(position, position)
                .unwrap(),
            0,
        );
        let other_locator = SemanticLocator::new(
            locator.mount(),
            locator.path().clone(),
            locator.language(),
            locator.declaration().clone(),
            locator.role(),
            anchor,
        );
        let other_target = UnmaterializedExternalTarget::new_for_resolver_owned_call(
            "test.Owner",
            "sink",
            1,
            false,
            None,
            other_locator.clone(),
        );
        let other_b = make_boundary(&calls[1], other_target);
        let root_key = base.root().artifact().key();
        let behavior = base.unmodeled_call_behavior();
        let compatibility = ExternalSummaryCompatibilityKey::new(
            SummarySchemaVersion::CURRENT,
            SummarySemanticsVersion::hash_bytes(b"22120"),
            SummaryContextKey::hash_bytes(b"22120"),
            SummaryBehaviorKey::hash_bytes(b"22120").with_unmodeled_call_behavior(behavior),
            root_key.dependencies(),
            behavior,
        );
        let bind = |boundaries: &[DispatchBoundary]| {
            let occurrences = unmaterialized_external_call_occurrences(boundaries);
            bind_snapshot_unmaterialized_procedure_summaries(
                &snapshot,
                &occurrences,
                root_key,
                compatibility,
            )
            .unwrap()
            .unwrap()
        };
        let ab = bind(&[a.clone(), b.clone()]);
        let ba = bind(&[b.clone(), a.clone()]);
        let only = bind(std::slice::from_ref(&b));
        let only_a = bind(std::slice::from_ref(&same_target_a));
        let both_same = bind(&[same_target_a.clone(), b.clone()]);
        let both_same_reverse = bind(&[b.clone(), same_target_a.clone()]);
        assert_eq!(both_same.fingerprint(), both_same_reverse.fingerprint());
        let executed = crate::semantic_summary::UnmaterializedExternalCallOccurrence::for_call(
            &calls[1],
            ExternalSummaryCallSlot::Executed,
            target.clone(),
        );
        let executed_set = bind_snapshot_unmaterialized_procedure_summaries(
            &snapshot,
            &[executed],
            root_key,
            compatibility,
        )
        .unwrap()
        .unwrap();
        assert_ne!(
            only.fingerprint_for_call_target(
                &calls[1],
                ExternalSummaryCallSlot::Declared,
                &locator
            ),
            executed_set.fingerprint_for_call_target(
                &calls[1],
                ExternalSummaryCallSlot::Executed,
                &locator
            )
        );
        assert_ne!(
            only_a.fingerprint_for_call_target(
                &calls[0],
                ExternalSummaryCallSlot::Declared,
                &locator
            ),
            only.fingerprint_for_call_target(
                &calls[1],
                ExternalSummaryCallSlot::Declared,
                &locator
            )
        );
        let mut only_a_plan = base.clone();
        Arc::make_mut(&mut only_a_plan.backbone).external_summaries = only_a;
        let mut only_b_plan = base.clone();
        Arc::make_mut(&mut only_b_plan.backbone).external_summaries = only.clone();
        assert_ne!(
            only_a_plan.external_summary_fingerprints_for(base.root()),
            only_b_plan.external_summary_fingerprints_for(base.root())
        );
        let multi = bind(&[same_target_a.clone(), other_b.clone()]);
        let multi_reverse = bind(&[other_b.clone(), same_target_a.clone()]);
        let other_only = bind(std::slice::from_ref(&other_b));
        assert_eq!(multi.fingerprint(), multi_reverse.fingerprint());
        assert_eq!(
            multi.summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator),
            only_a_plan
                .backbone
                .external_summaries
                .summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator)
        );
        assert_eq!(
            multi.summary_for_call_target(
                &calls[1],
                ExternalSummaryCallSlot::Declared,
                &other_locator
            ),
            other_only.summary_for_call_target(
                &calls[1],
                ExternalSummaryCallSlot::Declared,
                &other_locator
            )
        );
        assert!(
            multi
                .summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator)
                .is_some()
        );
        assert!(
            multi
                .summary_for_call_target(
                    &calls[1],
                    ExternalSummaryCallSlot::Declared,
                    &other_locator
                )
                .is_some()
        );
        let second_summary = multi
            .summary_for_call_target(&calls[1], ExternalSummaryCallSlot::Declared, &other_locator)
            .unwrap()
            .0;
        assert_eq!(
            second_summary.key().artifact().mount(),
            other_locator.mount()
        );
        assert_eq!(second_summary.key().artifact().path(), other_locator.path());
        assert_eq!(
            second_summary.key().artifact().language(),
            other_locator.language()
        );
        assert_eq!(ab.fingerprint(), ba.fingerprint());
        assert_eq!(ab.fingerprint(), only.fingerprint());
        assert!(ab.summary_for(&locator).is_none());
        assert!(
            ab.summary_for_call_target(&calls[0], ExternalSummaryCallSlot::Declared, &locator)
                .is_none()
        );
        assert!(
            ab.summary_for_call_target(&calls[1], ExternalSummaryCallSlot::Declared, &locator)
                .is_some()
        );
        assert!(authored_call_closures(&calls[0], &[&a.kind], &ab, false).is_empty());
        assert_eq!(
            authored_call_closures(&calls[1], &[&b.kind], &ab, false),
            authored_call_closures(&calls[1], &[&b.kind], &only, false)
        );
        assert_eq!(
            authored_call_closures(&calls[1], &[&b.kind], &ab, false).len(),
            1
        );
        let mut reverse_plan = base.clone();
        Arc::make_mut(&mut reverse_plan.backbone).external_summaries = ba;
        let mut plan = base.clone();
        Arc::make_mut(&mut plan.backbone).external_summaries = ab;
        assert_eq!(plan.public_fingerprint(), reverse_plan.public_fingerprint());
        let left = plan.carrier_summary_identities();
        let right = reverse_plan.carrier_summary_identities();
        assert_eq!(
            left[plan.root()].procedure_local_fingerprint(plan.root().semantics().locator()),
            right[plan.root()].procedure_local_fingerprint(plan.root().semantics().locator())
        );
        let context = OracleCallContext::empty();
        assert!(
            plan.authored_target_closure(
                &calls[0],
                &context,
                &locator,
                ExternalSummaryCallSlot::Declared
            )
            .is_none()
        );
        assert!(
            plan.authored_target_closure(
                &calls[1],
                &context,
                &locator,
                ExternalSummaryCallSlot::Declared
            )
            .is_some()
        );
        let transfers = |call: &CallSiteHandle| {
            let mut result = Vec::new();
            for input in plan
                .backbone
                .carriers
                .iter()
                .filter_map(|carrier| plan.carrier_id(carrier))
            {
                plan.visit_boundary_transfers(
                    call,
                    Some(&b.kind),
                    IcfgEdgeKind::CallToNormalContinuation,
                    false,
                    false,
                    input,
                    |transfer| {
                        result.push(transfer);
                        true
                    },
                );
            }
            result
        };
        assert!(
            transfers(&calls[0])
                .iter()
                .all(|transfer| transfer.model_fingerprint.is_none())
        );
        assert!(
            transfers(&calls[1])
                .iter()
                .any(|transfer| transfer.model_fingerprint.is_some())
        );
    }

    #[test]
    #[hardwon(
        "#22120: unavailable summary dependency must withhold only dependent roots and preserve independent sibling roots"
    )]
    fn issue_22120_unavailable_dependencies_prune_only_dependent_roots() {
        use crate::dataflow::{
            ExternalSummaryCompatibilityKey, SummaryBehaviorKey, SummaryContextKey,
            SummarySchemaVersion, SummarySemanticsVersion,
        };
        use crate::semantic_summary::{
            UnmaterializedExternalCallOccurrence, bind_active_unmaterialized_procedure_summaries,
            bind_snapshot_unmaterialized_procedure_summaries,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            SemanticLanguage, UnmaterializedExternalTarget,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
            compile_source, test_snapshot_from_compiled_pack_with_evidences,
        };
        use serde_json::json;
        let mut records = Vec::new();
        for (name, effects) in [
            (
                "wrapper",
                json!([{"kind":"call","event":"e.wrapper","callee":"s.missing"}]),
            ),
            (
                "ambiguous",
                json!([{"kind":"ambiguous_call","event":"e.ambiguous","input":{"kind":"parameter","ordinal":0},"candidates":["s.good","s.missing"]}]),
            ),
            (
                "cycle_a",
                json!([{"kind":"call","event":"e.a","callee":"s.cycle_b"}]),
            ),
            (
                "cycle_b",
                json!([{"kind":"call","event":"e.b1","callee":"s.cycle_a"},{"kind":"call","event":"e.b2","callee":"s.missing"}]),
            ),
            ("missing", json!([])),
            ("good", json!([])),
            ("independent", json!([])),
        ] {
            records.push(json!({"id":format!("s.{name}"),"target":{"path":"fixture.go","symbol":format!("test.Owner.{name}(value)"),"has_receiver":false,"parameter_count":1},"completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":effects}));
        }
        let source = json!({"schema_version":16,"pack_id":"test.22120.dependencies","version":"1.0.0","producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go","compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},"shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":records}}]});
        let make_snapshot = |source: &serde_json::Value| {
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            test_snapshot_from_compiled_pack_with_evidences(
                pack,
                vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "go".into(),
                    ecosystem: "go".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                CatalogPackSourceKind::EphemeralWorkspace,
            )
        };
        let snapshot = make_snapshot(&source);
        let plan = value_flow_plan_from_language(
            Language::Ruby,
            "flow.rb",
            "def run(value)\n Foo.a(value)\n Foo.b(value)\n Foo.c(value)\n Foo.d(value)\n Foo.e(value)\n Foo.f(value)\nend\n",
        );
        let calls = plan
            .root()
            .semantics()
            .call_sites()
            .iter()
            .map(|row| plan.root().call_site_handle(row.id).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(calls.len(), 6);
        let names = [
            "wrapper",
            "ambiguous",
            "cycle_a",
            "cycle_b",
            "good",
            "independent",
        ];
        let occurrences = calls
            .iter()
            .zip(names)
            .map(|(call, name)| {
                UnmaterializedExternalCallOccurrence::for_call(
                    call,
                    ExternalSummaryCallSlot::Declared,
                    UnmaterializedExternalTarget::new_modeled(
                        "test.Owner",
                        name,
                        SemanticLanguage::Standard(Language::Go),
                        1,
                        false,
                    )
                    .unwrap(),
                )
            })
            .collect::<Vec<_>>();
        let key = plan.root().artifact().key();
        let behavior = plan.unmodeled_call_behavior();
        let compatibility = ExternalSummaryCompatibilityKey::new(
            SummarySchemaVersion::CURRENT,
            SummarySemanticsVersion::hash_bytes(b"22120-dependencies"),
            SummaryContextKey::hash_bytes(b"22120-dependencies"),
            SummaryBehaviorKey::hash_bytes(b"22120-dependencies")
                .with_unmodeled_call_behavior(behavior),
            key.dependencies(),
            behavior,
        );
        let independent = bind_active_unmaterialized_procedure_summaries(
            snapshot.active_models(),
            &occurrences[5..],
            key,
            compatibility,
        )
        .unwrap()
        .unwrap();
        for set in [
            bind_active_unmaterialized_procedure_summaries(
                snapshot.active_models(),
                &occurrences,
                key,
                compatibility,
            )
            .unwrap()
            .unwrap(),
            bind_snapshot_unmaterialized_procedure_summaries(
                &snapshot,
                &occurrences,
                key,
                compatibility,
            )
            .unwrap()
            .unwrap(),
        ] {
            assert_eq!(
                set.summary_for_call_target(
                    &calls[5],
                    ExternalSummaryCallSlot::Declared,
                    occurrences[5].target.locator()
                ),
                independent.summary_for_call_target(
                    &calls[5],
                    ExternalSummaryCallSlot::Declared,
                    occurrences[5].target.locator()
                )
            );
            for (index, occurrence) in occurrences.iter().enumerate() {
                assert_eq!(
                    set.summary_for_call_target(
                        &calls[index],
                        ExternalSummaryCallSlot::Declared,
                        occurrence.target.locator()
                    )
                    .is_some(),
                    index >= 4,
                    "{}",
                    names[index]
                );
            }
        }
        let matched = snapshot
            .active_models()
            .procedure_summaries_for_external_target(&occurrences[0].target);
        let [selected] = matched.records.as_slice() else {
            panic!("wrapper selected: {matched:?}")
        };
        let family = snapshot
            .active_models()
            .procedure_summary_family(&selected.shard, ["s.wrapper"])
            .unwrap();
        let corrupt_payload = family
            .iter()
            .filter(|record| record.id != "s.missing")
            .cloned()
            .collect::<Vec<_>>();
        let result = crate::semantic_summary::lower_unmaterialized_summary_family_by_formal_locator(
            &corrupt_payload,
            ["s.wrapper"],
            &selected.shard,
            &[],
            key,
            compatibility,
        );
        assert!(
            matches!(
                result,
                Err(
                    crate::semantic_summary::ProcedureSummaryBindingError::ActiveModelSelection { .. }
                )
            ),
            "missing referenced ID must be a hard error"
        );
    }

    #[test]
    #[hardwon(
        "#22120: alternate formal locators must lower once into complete recursive dependency graphs"
    )]
    fn issue_22120_bound_nodes_preserve_recursive_peers_and_scale_linearly() {
        use crate::dataflow::{
            ExternalSummaryCallIdentity, ExternalSummaryCompatibilityKey, SummaryBehaviorKey,
            SummaryContextKey, SummaryDependencyKey, SummarySchemaVersion, SummarySemanticsVersion,
        };
        use crate::semantic_summary::{
            BOUND_NODE_COUNTS, UnmaterializedExternalCallOccurrence,
            bind_snapshot_unmaterialized_procedure_summaries,
        };
        use brokk_bifrost_analysis::analyzer::semantic::StableDigest;
        use brokk_bifrost_analysis::analyzer::semantic::{
            SemanticLanguage, SourceAnchor, SourcePosition, SourceSpan,
            UnmaterializedExternalTarget,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
            compile_source, test_snapshot_from_compiled_pack_with_evidences,
        };
        use serde_json::json;
        for case in ["acyclic", "self", "mutual", "scale"] {
            let count = if case == "scale" {
                8
            } else if case == "self" {
                1
            } else {
                2
            };
            let mut records = Vec::new();
            for i in 0..count {
                let callee = match case {
                    "acyclic" if i == 0 => Some(1),
                    "self" => Some(0),
                    "mutual" => Some(1 - i),
                    _ => None,
                };
                let effects = callee.map(|j| json!([{"kind":"call","event":format!("e{i}"),"callee":format!("s{j}")}])).unwrap_or(json!([]));
                records.push(json!({"id":format!("s{i}"),"target":{"path":"fixture.go","symbol":format!("test.Owner.f{i}(value)"),"has_receiver":false,"parameter_count":1},"completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":effects}));
            }
            let source = json!({"schema_version":16,"pack_id":"test.22120.boundnodes","version":"1.0.0","producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go","compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},"shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":records}}]});
            let pack = compile_source(
                SourceFormat::Json,
                &serde_json::to_vec(&source).unwrap(),
                &CompilerOptions::default(),
            )
            .unwrap();
            let snapshot = test_snapshot_from_compiled_pack_with_evidences(
                pack,
                vec![SemanticModelActivationEvidence {
                    authored_block: None,
                    language: "go".into(),
                    ecosystem: "go".into(),
                    package: None,
                    module: None,
                    toolchain: None,
                    target: None,
                    configuration: None,
                    production_input_digest: None,
                    verified_raw_artifacts: Vec::new(),
                }],
                CatalogPackSourceKind::EphemeralWorkspace,
            );
            let plan = value_flow_plan_from_language(
                Language::Ruby,
                "flow.rb",
                "def run(value)
 Foo.a(value)
end
",
            );
            let key = plan.root().artifact().key();
            let behavior = plan.unmodeled_call_behavior();
            let compatibility = ExternalSummaryCompatibilityKey::new(
                SummarySchemaVersion::CURRENT,
                SummarySemanticsVersion::hash_bytes(b"22120-bound"),
                SummaryContextKey::hash_bytes(b"22120-bound"),
                SummaryBehaviorKey::hash_bytes(b"22120-bound")
                    .with_unmodeled_call_behavior(behavior),
                key.dependencies(),
                behavior,
            );
            let mut occurrences = Vec::new();
            for i in 0..count {
                let member = format!("f{i}");
                let base = UnmaterializedExternalTarget::new_modeled(
                    "test.Owner",
                    member.as_str(),
                    SemanticLanguage::Standard(Language::Go),
                    1,
                    false,
                )
                .unwrap();
                for alt in 0..2 {
                    let loc = base.locator();
                    let mut segments = loc.declaration().segments().to_vec();
                    if alt == 1 {
                        let original = &segments[0];
                        segments[0] =
                            brokk_bifrost_analysis::analyzer::semantic::DeclarationSegment::named(
                                original.kind(),
                                format!("{}Alias", original.name().unwrap()),
                                original.anchor(),
                                original.sibling_ordinal(),
                            )
                            .unwrap();
                    }
                    let declaration =
                        brokk_bifrost_analysis::analyzer::semantic::DeclarationLocator::new(
                            segments,
                        )
                        .unwrap();
                    let pos =
                        SourcePosition::new((i * 2 + alt + 1) as u32, 0, (i * 2 + alt + 1) as u32);
                    let locator = SemanticLocator::new(
                        loc.mount(),
                        loc.path().clone(),
                        loc.language(),
                        declaration,
                        loc.role(),
                        SourceAnchor::new(SourceSpan::new(pos, pos).unwrap(), 0),
                    );
                    let target = UnmaterializedExternalTarget::new_for_resolver_owned_call(
                        "test.Owner",
                        member.as_str(),
                        1,
                        false,
                        None,
                        locator,
                    );
                    let id = ExternalSummaryCallIdentity::from_digest(StableDigest::sha256(
                        format!("{i}-{alt}").as_bytes(),
                    ));
                    occurrences.push(UnmaterializedExternalCallOccurrence::for_identity(
                        id,
                        ExternalSummaryCallSlot::Declared,
                        target,
                    ));
                }
            }
            BOUND_NODE_COUNTS.with(|counts| counts.set((0, 0)));
            let set = bind_snapshot_unmaterialized_procedure_summaries(
                &snapshot,
                &occurrences,
                key,
                compatibility,
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                BOUND_NODE_COUNTS.with(|counts| counts.get()),
                (1, 2 * count),
                "{case}"
            );
            let selected = occurrences
                .iter()
                .map(|occ| {
                    set.summary_for_call_identity_target(occ.call, occ.slot, occ.target.locator())
                        .expect("each occurrence authorized")
                        .0
                })
                .collect::<Vec<_>>();
            if case == "self" {
                for summary in &selected {
                    assert!(summary.recursive_group().is_some());
                    assert!(matches!(
                        summary.dependencies(),
                        [SummaryDependencyKey::Recursive(_)]
                    ));
                    assert_eq!(
                        summary.dependencies()[0].identity(),
                        summary.key().identity()
                    );
                }
                assert_ne!(
                    selected[0].key().identity(),
                    selected[1].key().identity(),
                    "targets={:?} / {:?}; summaries={:#?}",
                    occurrences[0].target.locator(),
                    occurrences[1].target.locator(),
                    set.all_summaries().map(|s| s.key()).collect::<Vec<_>>()
                );
                assert_ne!(selected[0].recursive_group(), selected[1].recursive_group());
            } else if case == "mutual" {
                assert_eq!(selected[0].recursive_group(), selected[2].recursive_group());
                assert!(selected[0].recursive_group().is_some());
                assert!(selected[1].recursive_group().is_none());
                assert!(
                    matches!(&selected[1].dependencies()[0], SummaryDependencyKey::Complete(k) if k.as_ref() == selected[2].key())
                );
            } else if case == "acyclic" {
                assert!(
                    matches!(&selected[0].dependencies()[0], SummaryDependencyKey::Complete(k) if k.as_ref() == selected[2].key())
                );
                assert!(
                    selected[2].dependencies().is_empty() && selected[3].dependencies().is_empty()
                );
            }
        }
    }

    #[test]
    #[hardwon("#22120: independent summary shards must visit each admitted occurrence only once")]
    fn issue_22120_per_shard_admission_visits_are_linear() {
        use crate::dataflow::{
            ExternalSummaryCallIdentity, ExternalSummaryCompatibilityKey, SummaryBehaviorKey,
            SummaryContextKey, SummarySchemaVersion, SummarySemanticsVersion,
        };
        use crate::semantic_summary::{
            LOWER_OCCURRENCE_VISITS, UnmaterializedExternalCallOccurrence,
            bind_snapshot_unmaterialized_procedure_summaries,
        };
        use brokk_bifrost_analysis::analyzer::semantic::{
            SemanticLanguage, StableDigest, UnmaterializedExternalTarget,
        };
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
            compile_source, test_snapshot_from_compiled_pack_with_evidences,
        };
        use serde_json::json;
        let shards = (0..8).map(|i| json!({"id":format!("s{i}"),"activation":[{}],"payload":{"kind":"procedure_summaries","summaries":[{"id":format!("m{i}"),"target":{"path":"fixture.go","symbol":format!("test.Owner.f{i}(value)"),"has_receiver":false,"parameter_count":1},"completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":[]}]}})).collect::<Vec<_>>();
        let source = json!({"schema_version":16,"pack_id":"test.22120.shards","version":"1.0.0","producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go","compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},"shards":shards});
        let pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let snapshot = test_snapshot_from_compiled_pack_with_evidences(
            pack,
            vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            CatalogPackSourceKind::EphemeralWorkspace,
        );
        let plan = value_flow_plan_from_language(
            Language::Ruby,
            "flow.rb",
            "def run(value)\n Foo.a(value)\nend\n",
        );
        let key = plan.root().artifact().key();
        let behavior = plan.unmodeled_call_behavior();
        let compatibility = ExternalSummaryCompatibilityKey::new(
            SummarySchemaVersion::CURRENT,
            SummarySemanticsVersion::hash_bytes(b"22120-shards"),
            SummaryContextKey::hash_bytes(b"22120-shards"),
            SummaryBehaviorKey::hash_bytes(b"22120-shards").with_unmodeled_call_behavior(behavior),
            key.dependencies(),
            behavior,
        );
        let occurrences = (0..8)
            .map(|i| {
                let target = UnmaterializedExternalTarget::new_modeled(
                    "test.Owner",
                    format!("f{i}"),
                    SemanticLanguage::Standard(Language::Go),
                    1,
                    false,
                )
                .unwrap();
                let call = ExternalSummaryCallIdentity::from_digest(StableDigest::sha256(
                    format!("call{i}").as_bytes(),
                ));
                UnmaterializedExternalCallOccurrence::for_identity(
                    call,
                    ExternalSummaryCallSlot::Declared,
                    target,
                )
            })
            .collect::<Vec<_>>();
        LOWER_OCCURRENCE_VISITS.with(|visits| visits.set(0));
        let set = bind_snapshot_unmaterialized_procedure_summaries(
            &snapshot,
            &occurrences,
            key,
            compatibility,
        )
        .unwrap()
        .unwrap();
        assert_eq!(LOWER_OCCURRENCE_VISITS.with(|visits| visits.get()), 8);
        for occurrence in &occurrences {
            assert!(
                set.summary_for_call_identity_target(
                    occurrence.call,
                    occurrence.slot,
                    occurrence.target.locator()
                )
                .is_some()
            );
        }

        // Two independently selected shards disagree on the same call and locator.
        // Both arms are individually bindable, but their joint occurrence is refused
        // before shard partitioning and therefore causes no lowering visits.
        let mut collision_source = source.clone();
        collision_source["shards"]
            .as_array_mut()
            .unwrap()
            .truncate(2);
        collision_source["shards"][1]["payload"]["summaries"][0]["target"]["symbol"] =
            json!("test.Other.f0(value)");
        let collision_pack = compile_source(
            SourceFormat::Json,
            &serde_json::to_vec(&collision_source).unwrap(),
            &CompilerOptions::default(),
        )
        .unwrap();
        let collision_snapshot = test_snapshot_from_compiled_pack_with_evidences(
            collision_pack,
            vec![SemanticModelActivationEvidence {
                authored_block: None,
                language: "go".into(),
                ecosystem: "go".into(),
                package: None,
                module: None,
                toolchain: None,
                target: None,
                configuration: None,
                production_input_digest: None,
                verified_raw_artifacts: Vec::new(),
            }],
            CatalogPackSourceKind::EphemeralWorkspace,
        );
        let first = occurrences[0].clone();
        let second_target = UnmaterializedExternalTarget::new_for_resolver_owned_call(
            "test.Other",
            "f0",
            1,
            false,
            None,
            first.target.locator().clone(),
        );
        let second = UnmaterializedExternalCallOccurrence::for_identity(
            first.call,
            first.slot,
            second_target,
        );
        let first_selected = collision_snapshot
            .active_models()
            .procedure_summaries_for_external_target(&first.target);
        let second_selected = collision_snapshot
            .active_models()
            .procedure_summaries_for_external_target(&second.target);
        let ([first_row], [second_row]) = (
            first_selected.records.as_slice(),
            second_selected.records.as_slice(),
        ) else {
            panic!("both shards must select: {first_selected:?} {second_selected:?}")
        };
        assert!(!Arc::ptr_eq(&first_row.shard, &second_row.shard));
        assert!(
            first_row
                .bind_unmaterialized_call_shape(&first.target)
                .is_some()
        );
        assert!(
            second_row
                .bind_unmaterialized_call_shape(&second.target)
                .is_some()
        );
        LOWER_OCCURRENCE_VISITS.with(|visits| visits.set(0));
        assert!(
            bind_snapshot_unmaterialized_procedure_summaries(
                &collision_snapshot,
                &[first, second],
                key,
                compatibility
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(LOWER_OCCURRENCE_VISITS.with(|visits| visits.get()), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18260: write summaries require call receipts and return-only boundaries must not consume relation admission"
    )]
    fn missing_executed_summary_uses_the_declared_summary() {
        use crate::dataflow::{
            ExternalSummaryCompatibilityKey, ExternalSummaryContentHash, ExternalSummaryModelId,
            ExternalSummaryOrigin, ProcedureSummaryIdentity, ProcedureSummaryKey,
            SummaryBehaviorKey, SummaryCompleteness, SummaryContextKey, SummaryExit,
            SummarySchemaVersion, SummarySemanticsVersion,
        };

        let mut master = value_flow_plan_from_source(
            "package fixture\nfunc sink(x string) string { return x }\nfunc run(value string) string { return sink(value) }\n",
        );
        let call = master
            .root()
            .semantics()
            .call_sites()
            .iter()
            .next()
            .unwrap();
        let call = master.root().call_site_handle(call.id).unwrap();
        let declared = master.root().semantics().locator().clone();
        let executed = master
            .root()
            .artifact()
            .procedures()
            .iter()
            .find(|procedure| procedure.locator() != &declared)
            .unwrap()
            .locator()
            .clone();
        let schema = SummarySchemaVersion::CURRENT;
        let semantics = SummarySemanticsVersion::hash_bytes(b"missing-executed-summary");
        let context = SummaryContextKey::hash_bytes(b"context");
        let behavior = SummaryBehaviorKey::hash_bytes(b"behavior")
            .with_unmodeled_call_behavior(master.unmodeled_call_behavior);
        let dependencies = master.root().artifact().key().dependencies();
        let origin = ExternalSummaryOrigin::new(
            ExternalSummaryModelId::new("test.declared-summary").unwrap(),
            ExternalSummaryContentHash::hash_bytes(b"declared"),
            1,
            true,
        )
        .unwrap();
        let identity = ProcedureSummaryIdentity::new(
            master.root().artifact().key().clone(),
            declared.declaration().clone(),
            schema,
            semantics,
            context,
            behavior,
            SummaryOrigin::External(origin),
        );
        let transfer = SummaryTransfer::try_new(
            SummaryPort::Parameter(0),
            SummaryExit::try_new(SummaryExitKind::Normal, SummaryPort::NormalReturn).unwrap(),
            SummaryEvidence::proven_complete(),
        )
        .unwrap();
        let key = ProcedureSummaryKey::try_new(identity, &[], None).unwrap();
        let return_only = SemanticProcedureSummary::try_new(
            key.clone(),
            vec![transfer.clone()],
            Vec::new(),
            Vec::new(),
            SummaryCompleteness::Complete,
        )
        .unwrap();
        let summary = SemanticProcedureSummary::try_new(
            key,
            vec![
                transfer,
                SummaryTransfer::try_new(
                    SummaryPort::Parameter(0),
                    SummaryExit::try_new(SummaryExitKind::Exceptional, SummaryPort::Parameter(0))
                        .unwrap(),
                    SummaryEvidence::proven_complete(),
                )
                .unwrap()
                .with_preserved_member_contents(),
            ],
            vec![SummaryEffect::new(
                SummaryEffectKey::sanitize(
                    SummaryPort::Parameter(0),
                    SummaryPort::Parameter(0),
                    ["sql"],
                ),
                SummaryEvidence::proven_complete(),
            )],
            Vec::new(),
            SummaryCompleteness::Complete,
        )
        .unwrap();
        let compatibility = ExternalSummaryCompatibilityKey::new(
            schema,
            semantics,
            context,
            behavior,
            dependencies,
            master.unmodeled_call_behavior,
        );
        let summaries = ExternalSemanticSummarySet::try_new(vec![summary], compatibility).unwrap();
        assert_eq!(
            master
                .clone()
                .with_external_summaries(summaries.clone())
                .unwrap_err(),
            ValueFlowPlanError::WriteSummaryRequiresBoundaryReceipts
        );
        // #18260: unscoped return-only receipts are not local relations and
        // must not exhaust the relation admission limit.
        let return_set =
            ExternalSemanticSummarySet::try_new(vec![return_only], compatibility).unwrap();
        let boundary = DispatchBoundary {
            kind: DispatchBoundaryKind::External(Some(declared.clone())),
            from_import_boundary: false,
            external_callee_identity: None,
            exact_external_target: None,
            unmaterialized_external_target: None,
            executed_external_target: None,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            partial_cause: None,
            provenance: Box::new([]),
        };
        let limits = ValueFlowPlanLimits::default().with_max_relations_for_test(1);
        let build = |boundaries: &[DispatchBoundary]| {
            ValueFlowPlan::with_limits_and_call_behavior_and_edge_kills_and_resolved_external_calls(
                master.root().clone(),
                vec![],
                vec![],
                Vec::new().into(),
                vec![],
                vec![],
                limits,
                master.unmodeled_call_behavior,
                vec![],
                return_set.clone(),
                boundaries,
                vec![],
            )
        };
        assert!(
            build(&[]).is_ok(),
            "the empty baseline fits the low relation limit"
        );
        let boundaries = vec![boundary; 20];
        let plan =
            build(&boundaries).expect("return-only boundaries do not consume relation admission");
        assert!(
            plan.backbone
                .modeled_boundaries
                .as_ref()
                .unwrap()
                .is_empty()
        );
        assert!(
            summaries
                .summary_for_call_target(&call, ExternalSummaryCallSlot::Declared, &declared)
                .is_some()
        );
        assert!(
            summaries
                .summary_for_call_target(&call, ExternalSummaryCallSlot::Executed, &executed)
                .is_none()
        );
        Arc::make_mut(&mut master.backbone).external_summaries = summaries.clone();
        let mut failed = master.clone();
        let backbone = Arc::make_mut(&mut failed.backbone);
        backbone.collection_cell_calls = vec![call.clone()].into_boxed_slice();
        backbone.collection_executed_targets =
            vec![(call.clone(), executed, true)].into_boxed_slice();
        failed = failed.with_external_summaries(summaries).unwrap();
        let boundary = DispatchBoundaryKind::External(Some(declared));
        // #18260: writes on an exceptional continuation must be inventoried
        // independently of ordinary return-to-caller writeback.
        Arc::make_mut(&mut master.backbone).modeled_boundaries =
            Some(vec![(call.clone(), boundary.clone())].into_boxed_slice());
        let exceptional_writes = master.external_write_candidates().unwrap();
        assert!(exceptional_writes.iter().any(|candidate| {
            candidate
                .transfer
                .output_port
                .as_ref()
                .is_some_and(|port| matches!(port.root(), SummaryPort::Parameter(0)))
                && !candidate.writeback_proven
        }));
        let mut saw_transfer = false;
        for carrier in master.backbone.carriers.iter() {
            let input = master.carrier_id(carrier).unwrap();
            for kind in [
                IcfgEdgeKind::CallToNormalContinuation,
                IcfgEdgeKind::CallToExceptionalContinuation,
            ] {
                let mut expected = Vec::new();
                let before = master.visit_boundary_transfers(
                    &call,
                    Some(&boundary),
                    kind,
                    false,
                    false,
                    input,
                    |transfer| {
                        expected.push(transfer);
                        true
                    },
                );
                let mut actual = Vec::new();
                let after = failed.visit_boundary_transfers(
                    &call,
                    Some(&boundary),
                    kind,
                    false,
                    false,
                    input,
                    |transfer| {
                        actual.push(transfer);
                        true
                    },
                );
                saw_transfer |= !expected.is_empty();
                assert_eq!((after, actual), (before, expected));
            }
        }
        assert!(saw_transfer, "the declared summary was actually applied");
        assert!(!failed.is_exact_class_residual(&call, &DispatchBoundaryKind::Unresolved));

        // #18260: two individually valid one-sink policies each reserve one
        // write-gap observer; a two-sink union must split at a limit of two.
        {
            use crate::taint::{
                SourceClassId, TaintAnalysisPlan, TaintBatchCompatibilityKey, TaintBatchPlanner,
                TaintPolicyPlan, TaintPropagationSemanticsId, TaintSinkBinding, TaintUniverse,
            };
            let class = SourceClassId::new("gap-test").unwrap();
            let universe = TaintUniverse::new(vec![class]).unwrap();
            let classes = universe.class_set(universe.classes()).unwrap();
            let point = call
                .procedure()
                .point_handle(
                    call.procedure()
                        .semantics()
                        .call_site(call.id())
                        .unwrap()
                        .point,
                )
                .unwrap();
            let SummaryInputBinding::Carrier(carrier) = master.summary_input_binding(
                &call,
                &SummaryPort::Parameter(0),
                SummaryCallBinding::default(),
            ) else {
                panic!("bound argument");
            };
            let mut plans = Vec::new();
            for ordinal in 0..2 {
                let mut flow = master.clone();
                flow.observer_limit = 2;
                let spec = ValueFlowSinkSpec::new(
                    ValueFlowEventKey::at_point(&point, ordinal, ValueFlowEventKind::Sink).unwrap(),
                    point.clone(),
                    ValueFlowObservationPhase::AfterEffects,
                    flow.backbone.carriers[carrier.index()].clone(),
                    ProofStatus::Proven,
                    EvidenceCompleteness::Complete,
                );
                Arc::make_mut(&mut flow.backbone).sinks = vec![BoundValueFlowSink {
                    id: ValueFlowSinkId::try_from_index(0).unwrap(),
                    carrier,
                    spec,
                }]
                .into_boxed_slice();
                let plan = TaintAnalysisPlan::new(
                    flow,
                    universe.clone(),
                    vec![],
                    vec![TaintSinkBinding::new(
                        ValueFlowSinkId::try_from_index(0).unwrap(),
                        classes.clone(),
                    )],
                    vec![],
                    vec![],
                )
                .unwrap();
                assert_eq!(plan.write_gaps().count(), 1);
                #[cfg(debug_assertions)]
                {
                    assert!(plan.modeled_write_is_covered(
                        &call,
                        &SummaryPort::Parameter(0),
                        IcfgEdgeKind::CallToExceptionalContinuation
                    ));
                    assert!(!plan.modeled_write_is_covered(
                        &call,
                        &SummaryPort::Parameter(0),
                        IcfgEdgeKind::CallToNormalContinuation
                    ));
                }
                plans.push(plan);
            }
            let digest = StableDigest::from_array([7; 32]);
            let semantics = TaintPropagationSemanticsId::new(
                &digest,
                master.root().semantics().locator(),
                &digest,
                &digest,
                &digest,
            );
            let compatibility = TaintBatchCompatibilityKey::with_call_behavior(
                semantics,
                master.unmodeled_call_behavior,
                universe.hash(),
            );
            let batches = TaintBatchPlanner::partition(
                plans
                    .into_iter()
                    .enumerate()
                    .map(|(index, plan)| {
                        TaintPolicyPlan::new(format!("policy-{index}"), compatibility, plan)
                            .unwrap()
                    })
                    .collect(),
            )
            .unwrap();
            assert_eq!(batches.len(), 2);
            assert!(batches.iter().all(|batch| batch.projections().len() == 1));
        }

        // Compare indexed discovery to the live boundary visitor, including a
        // retained projected carrier and both normal and exceptional exits.
        let SummaryInputBinding::Carrier(base) = master.summary_input_binding(
            &call,
            &SummaryPort::Parameter(0),
            SummaryCallBinding::default(),
        ) else {
            panic!("bound argument");
        };
        let projected = project_carrier(
            &master.backbone.carriers[base.index()],
            &[AccessSelector::Property("field".into())],
            ValueFlowPlanLimits::default().max_access_path(),
        )
        .unwrap();
        let index = ValueFlowCarrierId::try_from_index(master.backbone.carriers.len()).unwrap();
        let backbone = Arc::make_mut(&mut master.backbone);
        let mut carriers = backbone.carriers.to_vec();
        carriers.push(projected.clone());
        backbone.carriers = carriers.into_boxed_slice();
        backbone.carrier_ids.insert(projected, index);
        master.endpoint_projections = true;
        let indexed = master.external_write_candidates().unwrap();
        let proof = WritebackProofIndex::new(&master);
        let mut expected = Vec::new();
        for input in (0..master.backbone.carriers.len())
            .map(|i| ValueFlowCarrierId::try_from_index(i).unwrap())
        {
            for kind in [
                IcfgEdgeKind::CallToNormalContinuation,
                IcfgEdgeKind::CallToExceptionalContinuation,
            ] {
                master.visit_boundary_transfers(
                    &call,
                    Some(&boundary),
                    kind,
                    false,
                    false,
                    input,
                    |transfer| {
                        if let Some(port) = transfer.output_port.as_ref()
                            && matches!(
                                port.root(),
                                SummaryPort::Receiver | SummaryPort::Parameter(_)
                            )
                        {
                            expected.push((
                                input,
                                transfer.target,
                                port.clone(),
                                transfer.removed_labels.clone(),
                                proof.proven(&call, transfer.target, port, kind),
                            ));
                        }
                        true
                    },
                );
            }
        }
        let mut actual = indexed
            .iter()
            .map(|candidate| {
                (
                    candidate.input,
                    candidate.transfer.target,
                    candidate.transfer.output_port.clone().unwrap(),
                    candidate.transfer.removed_labels.clone(),
                    candidate.writeback_proven,
                )
            })
            .collect::<Vec<_>>();
        expected.sort();
        actual.sort();
        assert!(
            expected
                .iter()
                .any(|row| row.0 == index && row.3.iter().any(|label| label.as_ref() == "sql")),
            "projected input and its sanitizer were actually exercised"
        );
        assert_eq!(actual, expected);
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
        Arc::make_mut(&mut sink_a.backbone).sinks = vec![BoundValueFlowSink {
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
        Arc::make_mut(&mut sink_b.backbone).sinks = vec![BoundValueFlowSink {
            spec: changed,
            ..sink_a.backbone.sinks[0].clone()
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

        // #18260: reserve one observation for the batch's write gap.
        // Each member fits separately, but their two distinct sinks do not.
        let mut sink_c = sink_a.clone();
        let distinct = ValueFlowSinkSpec::new(
            ValueFlowEventKey::at_point(sink.point(), 1, ValueFlowEventKind::Sink).unwrap(),
            sink.point().clone(),
            sink.phase(),
            sink.carrier().clone(),
            sink.proof().clone(),
            sink.completeness().clone(),
        );
        Arc::make_mut(&mut sink_c.backbone).sinks = vec![BoundValueFlowSink {
            spec: distinct,
            ..sink_a.backbone.sinks[0].clone()
        }]
        .into_boxed_slice();
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility_with_sink_limit(
                &[&sink_a, &sink_c],
                1
            ),
            vec![vec![0], vec![1]]
        );
        assert_eq!(
            ValueFlowPlan::partition_observation_compatibility_with_sink_limit(
                &[&sink_a, &sink_c],
                2
            ),
            vec![vec![0, 1]]
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9925: propagation-compatible ICFG batches could inherit another root's selected snapshot gap discharge"
    )]
    fn actual_snapshot_domain_survives_masked_quality_and_plan_rebuilds() {
        use brokk_bifrost_analysis::analyzer::semantic::{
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
        Arc::make_mut(&mut selected.backbone).snapshot_discoveries =
            plain.backbone.snapshot_discoveries.clone();
        Arc::make_mut(&mut selected.backbone).snapshot_completeness =
            SnapshotCompletenessIndex::new(
                &selected.backbone.snapshot_procedures,
                &selected.backbone.snapshot_discoveries,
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
            union.backbone.snapshot_selection_domains,
            selected.backbone.snapshot_selection_domains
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
            rebuilt.backbone.snapshot_selection_domains,
            selected.backbone.snapshot_selection_domains
        );
        let mut quality = plain.clone();
        Arc::make_mut(&mut quality.backbone).snapshot_discoveries[0] =
            match &plain.backbone.snapshot_discoveries[0] {
                SnapshotDiscovery::Complete => SnapshotDiscovery::Incomplete { gap: None },
                _ => SnapshotDiscovery::Complete,
            };
        Arc::make_mut(&mut quality.backbone).snapshot_completeness = SnapshotCompletenessIndex::new(
            &quality.backbone.snapshot_procedures,
            &quality.backbone.snapshot_discoveries,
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
        Arc::make_mut(&mut plan.backbone).snapshot_procedures =
            vec![plan.root.clone(), second].into_boxed_slice();
        Arc::make_mut(&mut plan.backbone).snapshot_selection_domains =
            vec![(OracleCallContext::empty(), None); 2].into_boxed_slice();
        Arc::make_mut(&mut plan.backbone).snapshot_discoveries = vec![
            SnapshotDiscovery::Complete,
            SnapshotDiscovery::Incomplete { gap: None },
        ]
        .into_boxed_slice();
        let backbone = Arc::make_mut(&mut plan.backbone);
        backbone.snapshot_completeness = SnapshotCompletenessIndex::new(
            &backbone.snapshot_procedures,
            &backbone.snapshot_discoveries,
        );
        let digest = plan.propagation_semantics_digest();
        let mut reordered = plan.clone();
        Arc::make_mut(&mut reordered.backbone)
            .snapshot_procedures
            .reverse();
        Arc::make_mut(&mut reordered.backbone)
            .snapshot_selection_domains
            .reverse();
        Arc::make_mut(&mut reordered.backbone)
            .snapshot_discoveries
            .reverse();
        Arc::make_mut(&mut reordered.backbone).snapshot_completeness =
            SnapshotCompletenessIndex::new(
                &reordered.backbone.snapshot_procedures,
                &reordered.backbone.snapshot_discoveries,
            );
        assert_eq!(digest, reordered.propagation_semantics_digest());
        assert!(plan.has_same_propagation_semantics(&reordered));
        assert!(!plan.has_same_executable_owners(&reordered));
        let mut swapped = plan.clone();
        Arc::make_mut(&mut swapped.backbone)
            .snapshot_discoveries
            .reverse();
        Arc::make_mut(&mut swapped.backbone).snapshot_completeness = SnapshotCompletenessIndex::new(
            &swapped.backbone.snapshot_procedures,
            &swapped.backbone.snapshot_discoveries,
        );
        assert_ne!(digest, swapped.propagation_semantics_digest());
        let mut contextual = plan.clone();
        Arc::make_mut(&mut contextual.backbone).snapshot_selection_domains[0].0 =
            OracleCallContext::bounded(calls.clone(), OracleLimits::default());
        let contextual_digest = contextual.propagation_semantics_digest();
        assert_ne!(digest, contextual_digest);
        let mut truncated = contextual.clone();
        Arc::make_mut(&mut truncated.backbone).snapshot_selection_domains[0].0 =
            OracleCallContext::bounded(
                vec![calls[1].clone(), calls[0].clone(), calls[1].clone()],
                OracleLimits::default(),
            );
        assert_eq!(
            contextual.backbone.snapshot_selection_domains[0].0.calls(),
            truncated.backbone.snapshot_selection_domains[0].0.calls()
        );
        assert_ne!(contextual_digest, truncated.propagation_semantics_digest());

        Arc::make_mut(&mut contextual.backbone).snapshot_selection_domains[0].0 =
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
        use brokk_bifrost_analysis::analyzer::semantic::{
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
        assert_ne!(first.backbone.local_rules, second.backbone.local_rules);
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
        let before = plan.backbone.local_rules.len();
        let sliced = plan.retain_flows_reaching(std::iter::empty());

        assert!(
            sliced.backbone.local_rules.len() < before,
            "the dead assignment is sliced"
        );
        assert!(
            sliced
                .backbone
                .local_rules
                .iter()
                .any(|rule| rule.target == sliced.backbone.sinks[0].carrier),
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
        for rule in &plan.backbone.local_rules {
            if !points.contains(&rule.point) {
                points.push(rule.point.clone());
            }
        }
        assert!(points.len() >= 2, "fixture has rules at multiple points");

        let mut rules = plan.backbone.local_rules.to_vec();
        for (ordinal, rule) in rules.iter_mut().enumerate() {
            rule.point = points[ordinal % points.len()].clone();
            rule.event_index = u32::try_from(ordinal / points.len())
                .expect("fixture relation count fits an event index");
        }
        rules.sort_by(compare_local_rules);
        Arc::make_mut(&mut plan.backbone).local_rules = rules.into_boxed_slice();
        Arc::make_mut(&mut plan.backbone).local_rule_point_index =
            build_local_rule_point_index(&plan.backbone.local_rules);

        let expected_by_point = points
            .iter()
            .map(|point| {
                let expected_rules = plan
                    .backbone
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
                .backbone
                .local_rules
                .iter()
                .enumerate()
                .filter(|(_, rule)| &rule.point == point)
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            let indexed = plan
                .backbone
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

        Arc::make_mut(&mut plan.backbone).infeasible_points =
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

        Arc::make_mut(&mut plan.backbone).local_rules = Box::default();
        Arc::make_mut(&mut plan.backbone).local_rule_point_index =
            build_local_rule_point_index(&plan.backbone.local_rules);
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
            let expected =
                brokk_bifrost_analysis::analyzer::semantic::ProcedurePortHandle::parameter(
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
                ValueFlowPlanLimits::default().with_max_relations_for_test(limit),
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
            brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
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
            .backbone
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
        use brokk_bifrost_analysis::analyzer::semantic::{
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
        let source_carrier = base
            .backbone
            .carriers
            .first()
            .expect("fixture carrier")
            .clone();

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
            call_to_return: false,
            point: point.clone(),
            target: edge_target,
            kind: edge_kind,
            carrier: source_carrier.clone(),
            sources: trigger_list,
            labels: None,
        }]
        .into_boxed_slice();
        let local = base
            .backbone
            .local_rules
            .first()
            .expect("fixture local rule")
            .clone();
        let alternate_key_index = base
            .backbone
            .local_rules
            .first()
            .expect("fixture local rule")
            .target
            .index();
        assert_ne!(local.source.index(), alternate_key_index);
        let alternate_key = base.backbone.carrier_keys[alternate_key_index].clone();
        let local_source = local.source;
        let alternate_call = calls[1].clone();
        let call = calls[0].clone();
        Arc::make_mut(&mut base.backbone).call_rules = vec![CallFlowRule {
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
        let root = base.root.clone();
        let backbone = Arc::make_mut(&mut base.backbone);
        backbone.summary_location_bindings = vec![BoundSummaryLocationBinding {
            call: call.clone(),
            port: SummaryPort::Capture(crate::dataflow::SummaryLocationKey::from_digest(
                StableDigest::sha256(b"identity-capture"),
            )),
            carrier: Some(carrier_id),
        }]
        .into_boxed_slice();
        backbone.binding_pairs = vec![(call.clone(), second.clone())].into_boxed_slice();
        backbone.call_binding_index =
            CallBindingIndex::new(&backbone.binding_pairs, &backbone.incomplete_binding_calls);
        backbone.resolved_external_calls = vec![call.clone()].into_boxed_slice();
        backbone.collection_cell_calls = vec![call.clone()].into_boxed_slice();
        backbone.collection_executed_targets =
            vec![(call.clone(), root.semantics().locator().clone(), true)].into_boxed_slice();
        backbone.payload_calls = vec![(
            call.clone(),
            vec![brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Tuple(0)]
                .into_boxed_slice(),
        )]
        .into_boxed_slice();
        backbone.payload_projections =
            vec![(root.clone(), StableDigest::sha256(b"payload-projection"))].into_boxed_slice();
        backbone.snapshot_procedures = vec![root, second.clone()].into_boxed_slice();
        backbone.snapshot_selection_domains =
            vec![(OracleCallContext::empty(), None); 2].into_boxed_slice();
        backbone.snapshot_discoveries = vec![SnapshotDiscovery::Complete; 2].into_boxed_slice();
        backbone.snapshot_completeness = SnapshotCompletenessIndex::new(
            &backbone.snapshot_procedures,
            &backbone.snapshot_discoveries,
        );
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
        Arc::make_mut(&mut base.backbone).curated_call_models =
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
                let artifact_key =
                    brokk_bifrost_analysis::analyzer::semantic::SemanticArtifactKey::new(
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
        let summary_b = summary_for(b"summary B", summary_compatibility);
        let mut summary_plan_a = base.clone();
        Arc::make_mut(&mut summary_plan_a.backbone).external_summaries =
            ExternalSemanticSummarySet::try_new(vec![summary_a.clone()], summary_compatibility)
                .unwrap();
        let mut summary_plan_b = base.clone();
        Arc::make_mut(&mut summary_plan_b.backbone).external_summaries =
            ExternalSemanticSummarySet::try_new(vec![summary_b], summary_compatibility).unwrap();
        assert_ne!(
            summary_plan_a.propagation_semantics_digest(),
            summary_plan_b.propagation_semantics_digest(),
            "changing only the executed summary invalidates the plan"
        );
        let java = call_location_fixture(
            "class Holder { void run(java.util.Map<String, Object> map) { map.put(\"k\", \"v\"); } }",
            &["run"],
            &[],
        );
        assert!(matches!(
            java.procedures[0].semantics().call_sites()[0].declared_targets,
            CallableTargetResolution::Unknown
        ));
        assert_ne!(
            summary_plan_a.external_summary_fingerprints_for(&java.procedures[0]),
            summary_plan_b.external_summary_fingerprints_for(&java.procedures[0]),
            "changing only the executed summary invalidates the procedure"
        );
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
                    brokk_bifrost_analysis::analyzer::semantic::DependencyFingerprint::hash_bytes(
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
        Arc::make_mut(&mut base.backbone).external_summaries =
            external_set_for(summary_compatibility);
        for (field, summaries) in &external_compatibility_sets {
            assert_eq!(
                summaries.fingerprint(),
                base.backbone.external_summaries.fingerprint(),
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
            .backbone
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
        let alternate_collection_target = second.semantics().locator().clone();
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
                preservation:
                    brokk_bifrost_analysis::analyzer::semantic::ValuePreservation::Changing,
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
                    Arc::make_mut(&mut plan.backbone).external_summaries =
                        fingerprint_external_summaries.clone()
                }),
            ),
            (
                "external_summaries.compatibility.schema",
                Box::new({
                    let set = external_compatibility_sets[0].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.semantics",
                Box::new({
                    let set = external_compatibility_sets[1].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.context",
                Box::new({
                    let set = external_compatibility_sets[2].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.behavior",
                Box::new({
                    let set = external_compatibility_sets[3].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.dependencies",
                Box::new({
                    let set = external_compatibility_sets[4].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.unmodeled_call_behavior",
                Box::new({
                    let set = external_compatibility_sets[5].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "external_summaries.compatibility.behavior_read",
                Box::new({
                    let set = external_compatibility_sets[6].1.clone();
                    move |plan| Arc::make_mut(&mut plan.backbone).external_summaries = set.clone()
                }),
            ),
            (
                "curated_call_models.call",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).curated_call_models =
                        vec![ValueFlowCuratedCallModel::new(
                            alternate_call_for_model.clone(),
                            model.clone(),
                        )]
                        .into_boxed_slice();
                }),
            ),
            (
                "curated_call_models.fingerprint",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).curated_call_models =
                        vec![ValueFlowCuratedCallModel::new(
                            call.clone(),
                            alternate_model.clone(),
                        )]
                        .into_boxed_slice();
                }),
            ),
            (
                "carrier_keys",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).carrier_keys[local_source.index()] =
                        alternate_key.clone();
                }),
            ),
            (
                "local_rules.point",
                Box::new({
                    let alternate_local_point = alternate_local_point.clone();
                    move |plan| {
                        Arc::make_mut(&mut plan.backbone).local_rules[0].point =
                            alternate_local_point.clone()
                    }
                }),
            ),
            (
                "local_rules.event_index",
                Box::new(|plan| Arc::make_mut(&mut plan.backbone).local_rules[0].event_index += 1),
            ),
            (
                "local_rules.kind",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].kind =
                        if plan.backbone.local_rules[0].kind == ValueFlowRelationKind::Assignment {
                            ValueFlowRelationKind::OwnershipUnknown
                        } else {
                            ValueFlowRelationKind::Assignment
                        };
                }),
            ),
            (
                "local_rules.transfer",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].transfer =
                        Some(alternate_transfer)
                }),
            ),
            (
                "local_rules.source",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].source =
                        plan.backbone.local_rules[0].target;
                }),
            ),
            (
                "local_rules.target",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].target = local_source
                }),
            ),
            (
                "local_rules.proof",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].proof =
                        ProofStatus::Unproven("guard".into());
                }),
            ),
            (
                "local_rules.completeness",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].completeness =
                        EvidenceCompleteness::Partial("guard".into());
                }),
            ),
            (
                "local_rules.policy_local",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].policy_local =
                        !plan.backbone.local_rules[0].policy_local
                }),
            ),
            (
                "local_rules.strong_update",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].strong_update =
                        !plan.backbone.local_rules[0].strong_update
                }),
            ),
            (
                "local_rules.direct_cell_overwrite",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].direct_cell_overwrite =
                        !plan.backbone.local_rules[0].direct_cell_overwrite;
                }),
            ),
            (
                "local_rules.joins_same_event_alternative",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).local_rules[0].joins_same_event_alternative =
                        !plan.backbone.local_rules[0].joins_same_event_alternative;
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
                        Arc::make_mut(&mut plan.backbone).call_rules[0].context =
                            OracleCallContext::bounded(
                                vec![context_call.clone()],
                                brokk_bifrost_analysis::analyzer::semantic::OracleLimits::default(),
                            );
                    }
                }),
            ),
            (
                "call_rules.call",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].call = alternate_call.clone()
                }),
            ),
            (
                "call_rules.callee",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].callee = plan.root.clone()
                }),
            ),
            (
                "call_rules.kind",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].kind =
                        CallFlowRuleKind::NormalReturn
                }),
            ),
            (
                "call_rules.transfer",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].transfer =
                        Some(ValueTransfer {
                            kind: TransferKind::Copy,
                            operation: TransferOperation::None,
                        });
                }),
            ),
            (
                "call_rules.source",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].source =
                        plan.backbone.call_rules[0].target
                }),
            ),
            (
                "call_rules.target",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].target = local_source
                }),
            ),
            (
                "call_rules.proof",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].proof =
                        ProofStatus::Unproven("guard".into())
                }),
            ),
            (
                "call_rules.completeness",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).call_rules[0].completeness =
                        EvidenceCompleteness::Partial("guard".into());
                }),
            ),
            (
                "summary_location_bindings.call",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).summary_location_bindings[0].call =
                        alternate_call_for_binding.clone();
                }),
            ),
            (
                "summary_location_bindings.port",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).summary_location_bindings[0].port =
                        SummaryPort::Receiver
                }),
            ),
            (
                "summary_location_bindings.carrier",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).summary_location_bindings[0].carrier = None
                }),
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
                    Arc::make_mut(&mut plan.backbone).snapshot_procedures =
                        plan.backbone.snapshot_procedures[..1].into();
                    Arc::make_mut(&mut plan.backbone).snapshot_selection_domains =
                        plan.backbone.snapshot_selection_domains[..1].into();
                    Arc::make_mut(&mut plan.backbone).snapshot_discoveries =
                        plan.backbone.snapshot_discoveries[..1].into();
                    let backbone = Arc::make_mut(&mut plan.backbone);
                    backbone.snapshot_completeness = SnapshotCompletenessIndex::new(
                        &backbone.snapshot_procedures,
                        &backbone.snapshot_discoveries,
                    );
                }),
            ),
            (
                "binding_pairs.call",
                Box::new(move |plan| {
                    let backbone = Arc::make_mut(&mut plan.backbone);
                    backbone.binding_pairs[0].0 = alternate_call_for_pair.clone();
                    backbone.call_binding_index = CallBindingIndex::new(
                        &backbone.binding_pairs,
                        &backbone.incomplete_binding_calls,
                    );
                }),
            ),
            (
                "binding_pairs.callee",
                Box::new(move |plan| {
                    let backbone = Arc::make_mut(&mut plan.backbone);
                    backbone.binding_pairs[0].1 = alternate_callee_for_pair.clone();
                    backbone.call_binding_index = CallBindingIndex::new(
                        &backbone.binding_pairs,
                        &backbone.incomplete_binding_calls,
                    );
                }),
            ),
            (
                "resolved_external_calls",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).resolved_external_calls = Box::new([]);
                }),
            ),
            (
                "collection_cell_calls",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).collection_cell_calls = Box::new([]);
                }),
            ),
            (
                "collection_executed_targets.locator",
                Box::new(move |plan| {
                    Arc::make_mut(&mut plan.backbone).collection_executed_targets[0].1 =
                        alternate_collection_target.clone();
                }),
            ),
            (
                "collection_executed_targets.availability",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).collection_executed_targets[0].2 = false;
                }),
            ),
            (
                "payload_calls.path",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).payload_calls[0].1[0] =
                        brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep::Tuple(1)
                }),
            ),
            (
                "payload_projections.identity",
                Box::new(|plan| {
                    Arc::make_mut(&mut plan.backbone).payload_projections[0].1 =
                        StableDigest::sha256(b"other-projection")
                }),
            ),
            (
                "payload_calls.membership",
                Box::new(|plan| Arc::make_mut(&mut plan.backbone).payload_calls = Box::default()),
            ),
            (
                "guard_projection_mode",
                Box::new(|plan| {
                    plan.guard_projection_mode = brokk_bifrost_analysis::analyzer::semantic::partial_flow::GuardProjectionMode::PolicyProvedOnly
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
            .backbone
            .local_rules
            .iter()
            .position(|rule| rule.kind == ValueFlowRelationKind::MemoryStore)
            .expect("fixture publishes a memory-store rule");

        let mut changed = plan.clone();
        Arc::make_mut(&mut changed.backbone).local_rules[store].strong_update =
            !changed.backbone.local_rules[store].strong_update;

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
        use brokk_bifrost_analysis::analyzer::semantic::{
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
            .backbone
            .local_rules
            .iter()
            .position(|rule| rule.transfer.is_some())
            .expect("array copy publishes transfer metadata");
        let mut changed = plan.clone();
        Arc::make_mut(&mut changed.backbone).local_rules[transfer].transfer = Some(ValueTransfer {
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
        Arc::make_mut(&mut plan.backbone).local_rules[transfer].transfer =
            changed.backbone.local_rules[transfer].transfer;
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
    summaries.all_summaries().any(|summary| {
        summary.transfers().iter().any(|transfer| {
            transfer.input().projection().is_some() || transfer.exit().port().projection().is_some()
        })
    })
}

/// The field-read rule applied at source introduction: `parent` covers a
/// location carrier whose path it reads exactly.
fn covers_projected_child(parent: &AbstractLocation, candidate: &ValueFlowCarrier) -> bool {
    let ValueFlowCarrier::Location(child) = candidate else {
        return false;
    };
    brokk_bifrost_analysis::analyzer::semantic::partial_flow::fixpoint::exact_location_covers_read(
        parent, child,
    )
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
    path: &brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath,
    max_access_path: usize,
) -> Result<ValueFlowCarrier, ValueFlowPlanError> {
    use brokk_bifrost_analysis::analyzer::semantic::partial_flow::{HeapSelector, PartialFlowPort};
    let Some(PartialFlowPort::Heap { selectors, .. }) =
        crate::semantic_summary::project_summary_endpoint(
            call.procedure().semantics().locator(),
            PartialFlowPort::CallResult {
                call: call.id(),
                ordinal: None,
            },
            Some(path),
        )
    else {
        return Err(ValueFlowPlanError::InvalidSummaryLocationPort);
    };
    let selectors = selectors
        .iter()
        .map(|selector| match selector {
            HeapSelector::Field(locator) => {
                brokk_bifrost_analysis::analyzer::semantic::ScopedSemanticLocator::new(
                    call.procedure().artifact().clone(),
                    locator.clone(),
                )
                .map(AccessSelector::Field)
                .map_err(|_| ValueFlowPlanError::InvalidSummaryLocationPort)
            }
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
            brokk_bifrost_analysis::analyzer::semantic::OracleRelationOwner::Dispatch(call) => {
                Some(call)
            }
            _ => None,
        })
}

fn projection_summary_target<'a>(
    boundary: &'a DispatchBoundary,
    call: &CallSiteHandle,
    collection_targets: &'a [(CallSiteHandle, SemanticLocator, bool)],
) -> Option<(&'a SemanticLocator, ExternalSummaryCallSlot)> {
    if matches!(boundary.kind, DispatchBoundaryKind::Deferred { .. }) {
        return None;
    }
    collection_targets
        .binary_search_by(|(candidate, _, _)| compare_calls(candidate, call))
        .ok()
        .and_then(|index| {
            let (_, locator, available) = &collection_targets[index];
            available.then_some((locator, ExternalSummaryCallSlot::Executed))
        })
        .or_else(|| {
            boundary
                .target_locator()
                .map(|target| (target, ExternalSummaryCallSlot::Declared))
        })
}

/// A projected read consumes the named component, not the whole operand. The
/// snapshot's generic consumption collapse would otherwise join other variants
/// into that operand before the model gets to select its input.
fn projected_model_read_collapse(
    relation: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation,
    boundaries: &[DispatchBoundary],
    summaries: &ExternalSemanticSummarySet,
    collection_targets: &[(CallSiteHandle, SemanticLocator, bool)],
) -> bool {
    if relation.kind != ValueFlowRelationKind::ContainerCollapse {
        return false;
    }
    boundaries.iter().any(|boundary| {
        boundary_calls(boundary).any(|call| {
            let Some((target, slot)) =
                projection_summary_target(boundary, call, collection_targets)
            else {
                return false;
            };
            let Some((summary, mapping)) = summaries.summary_for_call_target(call, slot, target)
            else {
                return false;
            };
            if mapping.authority
                == crate::dataflow::ExternalSummaryShapeAuthority::PossibleRuntimeTarget
            {
                return false;
            }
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
        &brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors(
            observed.path().selectors(),
        ),
        &brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors(
            from.path().selectors(),
        ),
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
    #[cfg(any(test, feature = "test-support"))]
    materialized_call_rules: usize,
    #[cfg(any(test, feature = "test-support"))]
    relation_carrier_candidates: usize,
    #[cfg(any(test, feature = "test-support"))]
    materialized_memberships: usize,
    #[cfg(any(test, feature = "test-support"))]
    refused: usize,
}

impl PlanRelationAdmission {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            count: 0,
            #[cfg(any(test, feature = "test-support"))]
            materialized_call_rules: 0,
            #[cfg(any(test, feature = "test-support"))]
            relation_carrier_candidates: 0,
            #[cfg(any(test, feature = "test-support"))]
            materialized_memberships: 0,
            #[cfg(any(test, feature = "test-support"))]
            refused: 0,
        }
    }

    fn admit(&mut self, count: usize) -> Result<(), ValueFlowPlanError> {
        if count > self.limit - self.count {
            #[cfg(any(test, feature = "test-support"))]
            {
                self.refused += 1;
            }
            return Err(ValueFlowPlanError::LimitExceeded);
        }
        self.count += count;
        Ok(())
    }

    fn appended_relation_carriers(&mut self, count: usize) {
        #[cfg(any(test, feature = "test-support"))]
        {
            self.relation_carrier_candidates += count;
        }
        #[cfg(not(test))]
        let _count = count;
    }

    fn materialized_call_rule(&mut self) {
        #[cfg(any(test, feature = "test-support"))]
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
    /// Whether the caller location is proven to name the callee's member.
    found: FieldMatch,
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
            if rule.found == FieldMatch::Same
                && &formal.origin.location == rule.source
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
    brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation,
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
    collection_targets: &[(CallSiteHandle, SemanticLocator, bool)],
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
        for call in boundary_calls(boundary) {
            let Some((target, slot)) =
                projection_summary_target(boundary, call, collection_targets)
            else {
                continue;
            };
            let Some((summary, mapping)) = summaries.summary_for_call_target(call, slot, target)
            else {
                continue;
            };
            let binding = SummaryCallBinding::new(target, mapping);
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
                            projected_summary_carrier(call, base, path, limits.max_access_path())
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
            limits.max_access_path(),
        )?;
        targets
            .entry(target.path().root().clone())
            .or_default()
            .push(index);
    }
    let mut models_by_target: HashMap<AccessPathRoot, Vec<usize>> = HashMap::default();
    for (index, (_, target, _)) in model_edges.iter().enumerate() {
        let location = carrier_location(target, limits.max_access_path())?;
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
            let location = carrier_location(&demand, limits.max_access_path())?;
            for index in targets.get(location.path().root()).into_iter().flatten() {
                work += 1;
                if work > limits.max_relations() {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let relation = relations[*index];
                let target = ValueFlowCarrier::from(&relation.target);
                let source = ValueFlowCarrier::from(&relation.source);
                if let Some(projected) =
                    substitute_carrier_prefix(&demand, &target, &source, limits.max_access_path())?
                {
                    if projected == source && demand == target {
                        continue;
                    }
                    relation_admission.admit(1)?;
                    pending.push((relation.clone(), projected.clone(), demand.clone()));
                    if seen.insert(projected.clone()) {
                        if seen.len() > limits.max_carriers() {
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
                if work > limits.max_relations() {
                    return Err(ValueFlowPlanError::LimitExceeded);
                }
                let (source, target, preserves_contents) = &model_edges[*index];
                if !preserves_contents && &demand != target {
                    continue;
                }
                if let Some(projected) =
                    substitute_carrier_prefix(&demand, target, source, limits.max_access_path())?
                    && seen.insert(projected.clone())
                {
                    if seen.len() > limits.max_carriers() {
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
                    if seen.len() > limits.max_carriers() {
                        return Err(ValueFlowPlanError::LimitExceeded);
                    }
                    carriers.push(carrier.clone());
                    queue.push_back(carrier.clone());
                }
            }
            let target = carrier_location(&rule.target, limits.max_access_path())?;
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
) -> Option<brokk_bifrost_analysis::analyzer::semantic::ValueHandle> {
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
    slot: ExternalSummaryCallSlot,
    summaries: &ExternalSemanticSummarySet,
    exact_external_receiver: bool,
    bindable: impl FnOnce(&[SummaryTransfer], SummaryCallBinding<'_>) -> bool,
) -> Option<AuthoredArmClosure> {
    let (summary, call_shape) = summaries.summary_for_call_target(call, slot, target)?;
    if call_shape.authority == crate::dataflow::ExternalSummaryShapeAuthority::PossibleRuntimeTarget
    {
        return None;
    }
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
    Some(AuthoredArmClosure::new(
        call.clone(),
        context.clone(),
        target.clone(),
        origin.clone(),
    ))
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
                ExternalSummaryCallSlot::Declared,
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
    mount: brokk_bifrost_analysis::analyzer::semantic::WorkspaceMountId,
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
    mount: brokk_bifrost_analysis::analyzer::semantic::WorkspaceMountId,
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
    endpoint: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowEndpoint,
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

#[doc(hidden)]
pub fn call_location_oracle_limits(max_access_path: usize) -> OracleLimits {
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
    formal: &brokk_bifrost_analysis::analyzer::semantic::ProcedurePortHandle,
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
    port: &brokk_bifrost_analysis::analyzer::semantic::ProcedurePortHandle,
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

#[doc(hidden)]
pub fn value_location(
    value: &brokk_bifrost_analysis::analyzer::semantic::ValueHandle,
    limits: OracleLimits,
) -> Result<AbstractLocation, ValueFlowPlanError> {
    let root = AccessPathRoot::Value(value.clone());
    let object = AbstractObject::new(root.clone(), ObjectCardinality::Unknown)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    let path = AccessPath::exact(root, Vec::new(), limits)
        .map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)?;
    AbstractLocation::new(object, path).map_err(|_| ValueFlowPlanError::InvalidCallArgumentLocation)
}

fn relation_has_identity_barrier(
    relation: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation,
) -> bool {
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
    relation: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation,
) -> bool {
    relation_transfer(relation)
        .is_some_and(|transfer| !transfer.is_some_and(ValueTransfer::preserves_member_contents))
}

/// The transfer this relation crosses, when it crosses one.
///
/// The outer `Option` is whether a transfer applies at all; the inner one is
/// whether its exact payload is retained on the relation.
fn relation_transfer(
    relation: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation,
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
#[doc(hidden)]
pub fn caller_storage_origins<'snapshot>(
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

/// Caller storage shared with an actual at a call boundary. Copies are
/// excluded by the storage-origin walk used by the value-flow plan.
pub fn caller_storage_locations(
    actual: &brokk_bifrost_analysis::analyzer::semantic::CallArgumentEndpoint,
    snapshot: &brokk_bifrost_analysis::analyzer::semantic::ValueFlowSnapshot,
    limits: ValueFlowPlanLimits,
) -> CallerContentLocations {
    assert!(
        actual.value().procedure() == snapshot.procedure(),
        "a caller's storage origins are read from the caller's own snapshot"
    );
    let search = caller_storage_origins(
        actual,
        Some(snapshot),
        limits.max_carriers(),
        call_location_oracle_limits(limits.max_access_path()),
        &mut CallerOriginIndexes::default(),
    );
    CallerContentLocations {
        locations: search
            .origins
            .into_iter()
            .map(|origin| CallerContentLocation {
                proven_complete: origin.proof == brokk_bifrost_analysis::analyzer::semantic::ProofStatus::Proven
                    && origin.completeness
                        == brokk_bifrost_analysis::analyzer::semantic::EvidenceCompleteness::Complete,
                location: origin.location,
            })
            .collect(),
        complete: !search.incomplete,
        components: Vec::new(),
        components_complete: false,
    }
}

/// The caller locations backing the contents of `actual`, in the caller's
/// own `snapshot`. The composition engine roots a callee's heap input port at
/// these locations, as the plan's call-location rules do.
pub fn caller_content_locations(
    actual: &brokk_bifrost_analysis::analyzer::semantic::ValueHandle,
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
        limits.max_carriers(),
        call_location_oracle_limits(limits.max_access_path()),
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
        HashSet<
            Box<[brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::HeapSelector]>,
        >,
    > = HashMap::default();
    for origin in locations
        .iter()
        .filter(|origin| origin.proven_complete && origin.location.path().is_exact())
    {
        origin_prefixes
            .entry(origin.location.path().root())
            .or_default()
            .insert(
                brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors(
                    origin.location.path().selectors(),
                ),
            );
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
            let selectors =
                brokk_bifrost_analysis::analyzer::semantic::partial_flow::heap_selectors(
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
            } else if components.len().saturating_add(locations.len()) < limits.max_carriers() {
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
#[doc(hidden)]
pub struct CallerOriginIndexes<'snapshot> {
    entries: Vec<CallerOriginIndex<'snapshot>>,
}

struct CallerOriginIndex<'snapshot> {
    snapshot: &'snapshot ValueFlowSnapshot,
    incoming: HashMap<
        &'snapshot brokk_bifrost_analysis::analyzer::semantic::ValueHandle,
        Vec<&'snapshot brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation>,
    >,
    member_owners: HashSet<&'snapshot brokk_bifrost_analysis::analyzer::semantic::ValueHandle>,
    addressed_places:
        HashMap<brokk_bifrost_analysis::analyzer::semantic::ValueId, Vec<Option<AccessPathRoot>>>,
    /// Resume values of directly awaited calls (#18156).
    await_results: HashSet<brokk_bifrost_analysis::analyzer::semantic::ValueId>,
    /// Call-defined exceptional values, distinct from local throws.
    thrown_results: HashSet<brokk_bifrost_analysis::analyzer::semantic::ValueId>,
    members: CallerMemberIndex<'snapshot>,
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
                        brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::heap::exact_addressed_pointer_root(snapshot.procedure(), alias));
                }
            }
            let semantics = snapshot.procedure().semantics();
            let await_results = semantics
                .call_sites()
                .iter()
                .filter_map(|call| {
                    brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(
                        snapshot.procedure(),
                        call.id,
                    )
                })
                .map(|direct| direct.result)
                .collect();
            self.entries.push(CallerOriginIndex {
                snapshot,
                incoming,
                member_owners,
                addressed_places,
                await_results,
                thrown_results: semantics
                    .call_sites()
                    .iter()
                    .filter_map(|call| call.thrown)
                    .collect(),
                members: CallerMemberIndex::new(snapshot),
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
    stops_walk: fn(&brokk_bifrost_analysis::analyzer::semantic::ValueFlowRelation) -> bool,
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
        value: brokk_bifrost_analysis::analyzer::semantic::ValueHandle,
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
        // A directly awaited call's resume value is the body's returned
        // object, not an alias of the awaited coroutine (#18156): it is its
        // own storage root, as a call result is, so the body's returned
        // members project there.
        let Some(relations) = incoming
            .get(&current.value)
            .filter(|_| !index.await_results.contains(&current.value.id()))
        else {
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
        // Exceptional returns carry the thrown value but do not project
        // its members back into this caller. A second call that observes
        // such a member lacks a complete source for its input (#2276).
        if kind == CallFlowRuleKind::Call
            && let AccessPathRoot::Value(value) = origin.location.path().root()
            && let Some(snapshot) = caller_snapshot
            && value.procedure() == snapshot.procedure()
            && caller_origins
                .for_snapshot(snapshot)
                .thrown_results
                .contains(&value.id())
        {
            complete = false;
        }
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
            let spellings = match caller_snapshot {
                Some(snapshot) => caller_origins
                    .for_snapshot(snapshot)
                    .members
                    .spellings(location),
                None => vec![(location, FieldMatch::Same)],
            };
            // The last copy is the original, so one spelling clones nothing.
            let evidence = std::iter::repeat_n((proof, completeness), spellings.len());
            for ((location, found), (proof, completeness)) in spellings.into_iter().zip(evidence) {
                let proof = if found == FieldMatch::Same {
                    proof
                } else {
                    merge_call_rule_proof(
                        &proof,
                        ProofStatus::Unproven(
                            "the member's owner is not known in both files".into(),
                        ),
                    )
                };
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
                    found,
                    proof,
                    completeness,
                })?;
            }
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
    let max_origins = limits.max_carriers();
    let path_limits = call_location_oracle_limits(limits.max_access_path());
    let (coverage_proof, coverage_completeness) = binding_coverage_quality(bindings);
    let mut complete = true;
    let mut returns = Vec::new();
    for binding in bindings.bindings() {
        match binding {
            CallBinding::Receiver { actual, formal, .. } => {
                let actual = CallArgumentEndpoint::Value(actual.clone());
                let formal_locations = formal_location_carriers(callee_snapshot, formal, demanded);
                if matches!(
                    bindings.candidate().member_receiver_preparation(),
                    Some(
                        brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation::CopyValue
                            | brokk_bifrost_analysis::analyzer::semantic::MemberReceiverPreparation::CopyPointee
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
                                brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort::Receiver
                            }
                            ProcedurePortKind::Parameter { ordinal } => {
                                brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort::Parameter {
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
                if bindings
                    .port_step(CallBindingPort::Result(result))
                    .incomplete
                    .is_some()
                {
                    complete = false;
                }
                returns.push((formal.clone(), result.clone()));
            }
            CallBinding::ImplicitArgument { .. } | CallBinding::ExceptionalReturn { .. } => {}
        }
    }
    returns.extend(await_resume_return(bindings));
    for (formal, result) in returns {
        let actual = CallArgumentEndpoint::Value(result);
        let formal_locations = formal_location_carriers(callee_snapshot, &formal, demanded);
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
                        found: FieldMatch::Same,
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
    #[cfg(any(test, feature = "test-support"))]
    retained_edges: usize,
    #[cfg(any(test, feature = "test-support"))]
    setup_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    dirty_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    scheduling_visits: usize,
    #[cfg(any(test, feature = "test-support"))]
    forward_schedules: usize,
    #[cfg(any(test, feature = "test-support"))]
    backward_schedules: usize,
    #[cfg(any(test, feature = "test-support"))]
    delta_attempts: usize,
}

impl GlobalLocationConstruction {
    fn new(limit: usize) -> Self {
        Self {
            edges: PlanRelationAdmission::new(limit),
            work: PlanRelationAdmission::new(limit),
            #[cfg(any(test, feature = "test-support"))]
            retained_edges: 0,
            #[cfg(any(test, feature = "test-support"))]
            setup_visits: 0,
            #[cfg(any(test, feature = "test-support"))]
            dirty_visits: 0,
            #[cfg(any(test, feature = "test-support"))]
            scheduling_visits: 0,
            #[cfg(any(test, feature = "test-support"))]
            forward_schedules: 0,
            #[cfg(any(test, feature = "test-support"))]
            backward_schedules: 0,
            #[cfg(any(test, feature = "test-support"))]
            delta_attempts: 0,
        }
    }
}

/// Global locations in each procedure's closure, keyed by procedure.
type GlobalLocationReach<'snapshot> = HashMap<
    brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
    Box<[&'snapshot AbstractLocation]>,
>;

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
            #[cfg(any(test, feature = "test-support"))]
            {
                admission.materialized_memberships += 1;
            }
            Ok(true)
        }
    }
    let mut reach: HashMap<brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey, Reach> =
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
        caller: brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
        callee: brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
        consumed: usize,
    }
    let mut edges = Vec::new();
    let mut consumers: HashMap<_, Vec<(usize, usize)>> = HashMap::default();
    let mut current = std::collections::BTreeSet::new();
    let mut next = std::collections::BTreeSet::new();
    for (rank, input) in bindings.iter().enumerate() {
        // Charge even self edges and empty binding payloads before setup.
        construction.work.admit(1)?;
        #[cfg(any(test, feature = "test-support"))]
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
        #[cfg(any(test, feature = "test-support"))]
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
        #[cfg(any(test, feature = "test-support"))]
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
                #[cfg(any(test, feature = "test-support"))]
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
                #[cfg(any(test, feature = "test-support"))]
                {
                    construction.scheduling_visits += 1;
                }
                if consumer_rank > rank {
                    #[cfg(any(test, feature = "test-support"))]
                    {
                        construction.forward_schedules += 1;
                    }
                    current.insert((consumer_rank, consumer));
                } else {
                    #[cfg(any(test, feature = "test-support"))]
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
    let respelled = brokk_bifrost_analysis::analyzer::semantic::SemanticLocator::new(
        locator.mount(),
        locator.path().clone(),
        locator.language(),
        caller.semantics().locator().declaration().clone(),
        locator.role(),
        locator.anchor(),
    );
    brokk_bifrost_analysis::analyzer::semantic::ScopedSemanticLocator::new(
        member.scope().clone(),
        respelled,
    )
    .map_or_else(|_| selector.clone(), AccessSelector::Field)
}

/// Match two already retained member locations beneath one proven capture cell.
/// Exact index handles can differ across procedures only when their typed
/// constant payload establishes equality. Opaque constants and dynamic values
/// do not establish it; unequal strings can still be unresolved spellings.
#[doc(hidden)]
pub fn is_capture_location_projection(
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
        use brokk_bifrost_analysis::analyzer::semantic::IndexSelector;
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
            AccessSelector::Index(
                brokk_bifrost_analysis::analyzer::semantic::IndexSelector::Constant(value),
            ) => AccessSelector::Index(
                brokk_bifrost_analysis::analyzer::semantic::IndexSelector::Constant(*value),
            ),
            AccessSelector::Index(
                brokk_bifrost_analysis::analyzer::semantic::IndexSelector::Any,
            ) => {
                lossy = true;
                AccessSelector::Index(
                    brokk_bifrost_analysis::analyzer::semantic::IndexSelector::Any,
                )
            }
            AccessSelector::Index(
                brokk_bifrost_analysis::analyzer::semantic::IndexSelector::Exact(_),
            ) => {
                // The exact index handle belongs to the callee procedure. A
                // caller plan cannot retain it after root substitution; the
                // structured wildcard is the precise bounded approximation.
                lossy = true;
                AccessSelector::Index(
                    brokk_bifrost_analysis::analyzer::semantic::IndexSelector::Any,
                )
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

fn call_binding_port_reason(reason: CallBindingPortIncomplete) -> &'static str {
    match reason {
        CallBindingPortIncomplete::LoneResultOfMultiResultCallee => {
            "lone result of multi-result callee"
        }
        CallBindingPortIncomplete::UnmodeledAwait => {
            "awaited result of a callee the await does not run"
        }
        _ => "incomplete call binding port",
    }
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
    if let Some((formal, result)) = await_resume_return(bindings) {
        visit(
            CallFlowRuleKind::NormalReturn,
            ValueFlowCarrier::Port(formal),
            ValueFlowCarrier::for_value(result),
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
            None,
        )?;
    }
    Ok(())
}

/// The callee's normal-return port and the await resume value a directly
/// awaited lazy call's return reaches (#18156). Native bindings leave that
/// call's result, the constructed coroutine or future, open with
/// `AwaitResumeDelivery` and bind no return. The plan delivers the return at
/// the await's resume value instead. The return edge lands that fact at the
/// call's continuation; the resume's own relation only adds to the value, and
/// taint liveness retains it until the resume defines it. Any other opening
/// of the result port keeps it open.
fn await_resume_return(
    bindings: &CallBindings,
) -> Option<(
    ProcedurePortHandle,
    brokk_bifrost_analysis::analyzer::semantic::ValueHandle,
)> {
    let call = bindings.call();
    let procedure = call.procedure();
    let result = procedure.value_handle(procedure.semantics().call_site(call.id())?.result?)?;
    if bindings
        .port_step(CallBindingPort::Result(&result))
        .incomplete
        != Some(CallBindingPortIncomplete::AwaitResumeDelivery)
    {
        return None;
    }
    let direct =
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::ports::DirectAwaits::for_call(
            procedure,
            call.id(),
        )
        .expect("native bindings deliver at the resume only for a direct await");
    Some((
        ProcedurePortHandle::normal_return(bindings.callee().clone()),
        procedure
            .value_handle(direct.result)
            .expect("an await result is a live semantic value"),
    ))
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

fn build_probe_index(sinks: &[BoundValueFlowSink]) -> ObservationIndex {
    let mut by_point_phase = HashMap::<ObservationKey, Vec<usize>>::default();
    for (index, sink) in sinks.iter().enumerate() {
        if sink.spec.conditional_activation().is_some() {
            by_point_phase
                .entry(ObservationKey {
                    point: sink.spec.point().clone(),
                    phase: sink.spec.phase(),
                })
                .or_default()
                .push(index);
        }
    }
    ObservationIndex {
        by_point_phase: by_point_phase
            .into_iter()
            .map(|(key, positions)| (key, positions.into_boxed_slice()))
            .collect(),
    }
}

/// Whether `point` has a successor edge to `target` of `kind`.
fn successor_edge_exists(
    point: &ProgramPointHandle,
    target: brokk_bifrost_analysis::analyzer::semantic::ProgramPointId,
    kind: brokk_bifrost_analysis::analyzer::semantic::ControlEdgeKind,
) -> bool {
    point
        .procedure()
        .semantics()
        .successor_edges(point.id())
        .any(|(_, edge)| edge.target_point == target && edge.kind == kind)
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
    /// Globals an unmodeled call can read but was proved not to write.
    read_only_globals: Vec<ValueFlowCarrierId>,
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
            .saturating_add(self.read_only_globals.capacity())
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
    call_unwritable_globals: &HashSet<ValueFlowCarrier>,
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
            if call_unwritable_globals.contains(carrier) {
                index.read_only_globals.push(id);
            } else {
                index.bounded_globals.push(id);
            }
        } else if let Some(component) = root_carrier(root)
            .and_then(|carrier| carrier_ids.get(&carrier).copied())
            .map(|carrier| carrier_components[carrier.index()])
        {
            index.location_components.insert(id, component);
            index.by_component.entry(component).or_default().push(id);
        }
    }
    index.bounded_globals.sort_unstable();
    index.read_only_globals.sort_unstable();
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
    use brokk_bifrost_analysis::analyzer::semantic::{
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
    left.backbone.local_rules.len() == right.backbone.local_rules.len()
        && left
            .backbone
            .local_rules
            .iter()
            .zip(&right.backbone.local_rules)
            .all(|(left_rule, right_rule)| {
                left_rule.point == right_rule.point
                    && left_rule.event_index == right_rule.event_index
                    && left_rule.kind == right_rule.kind
                    && left_rule.transfer == right_rule.transfer
                    && left.backbone.carrier_keys[left_rule.source.index()]
                        == right.backbone.carrier_keys[right_rule.source.index()]
                    && left.backbone.carrier_keys[left_rule.target.index()]
                        == right.backbone.carrier_keys[right_rule.target.index()]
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
    left.backbone.call_rules.len() == right.backbone.call_rules.len()
        && left
            .backbone
            .call_rules
            .iter()
            .zip(&right.backbone.call_rules)
            .all(|(left_rule, right_rule)| {
                left_rule.context == right_rule.context
                    && left_rule.call == right_rule.call
                    && left_rule.callee == right_rule.callee
                    && left_rule.kind == right_rule.kind
                    && left_rule.transfer == right_rule.transfer
                    && left.backbone.carrier_keys[left_rule.source.index()]
                        == right.backbone.carrier_keys[right_rule.source.index()]
                    && left.backbone.carrier_keys[left_rule.target.index()]
                        == right.backbone.carrier_keys[right_rule.target.index()]
                    && left_rule.proof == right_rule.proof
                    && left_rule.completeness == right_rule.completeness
            })
}

fn same_summary_location_bindings(left: &ValueFlowPlan, right: &ValueFlowPlan) -> bool {
    left.backbone.summary_location_bindings.len() == right.backbone.summary_location_bindings.len()
        && left
            .backbone
            .summary_location_bindings
            .iter()
            .zip(&right.backbone.summary_location_bindings)
            .all(|(left_binding, right_binding)| {
                left_binding.call == right_binding.call
                    && left_binding.port == right_binding.port
                    && left_binding
                        .carrier
                        .map(|carrier| &left.backbone.carrier_keys[carrier.index()])
                        == right_binding
                            .carrier
                            .map(|carrier| &right.backbone.carrier_keys[carrier.index()])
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

/// Memo of whether two plans' activation trigger lists name the same source
/// events, so many probes sharing one interned list compare it once. Keys are
/// plan addresses used only for identity while both plans are borrowed.
type TriggerListPair = (
    *const ValueFlowPlan,
    ValueFlowSourceListId,
    *const ValueFlowPlan,
    ValueFlowSourceListId,
);

#[derive(Default)]
struct TriggerListEquality(std::cell::RefCell<HashMap<TriggerListPair, bool>>);

impl TriggerListEquality {
    fn same(
        &self,
        left: &ValueFlowPlan,
        left_list: ValueFlowSourceListId,
        right: &ValueFlowPlan,
        right_list: ValueFlowSourceListId,
    ) -> bool {
        let key = (
            std::ptr::from_ref(left),
            left_list,
            std::ptr::from_ref(right),
            right_list,
        );
        if let Some(same) = self.0.borrow().get(&key) {
            return *same;
        }
        let same = left.source_list_keys(left_list) == right.source_list_keys(right_list);
        self.0.borrow_mut().insert(key, same);
        same
    }
}

fn same_sink_spec(
    left: &ValueFlowPlan,
    a: &ValueFlowSinkSpec,
    right: &ValueFlowPlan,
    b: &ValueFlowSinkSpec,
    lists: &TriggerListEquality,
) -> bool {
    a.key() == b.key()
        && a.point() == b.point()
        && a.phase() == b.phase()
        && a.carrier() == b.carrier()
        && a.proof() == b.proof()
        && a.completeness() == b.completeness()
        && a.dispatch_obligations() == b.dispatch_obligations()
        && match (a.conditional_activation(), b.conditional_activation()) {
            (None, None) => true,
            (Some((a_list, a_edge)), Some((b_list, b_edge))) => {
                a_edge == b_edge && lists.same(left, a_list, right, b_list)
            }
            _ => false,
        }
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
        .then_with(|| left.call_to_return.cmp(&right.call_to_return))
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
            && previous.call_to_return == row.call_to_return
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
        lists
            .get_checked(list)
            .is_some_and(|ids| !ids.is_empty() && ids.iter().all(|id| id.index() < sources.len()))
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
                call_to_return: spec.call_to_return,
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
    use crate::inline_project::InlineTestProject;
    use crate::value_flow::ValueFlowEventKind;
    use brokk_bifrost_analysis::analyzer::semantic::{
        CancellationToken, SemanticBudget, SemanticRequest,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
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
            brokk_bifrost_analysis::analyzer::semantic::ProcedurePortHandle::parameter(
                root.clone(),
                0,
            )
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
                        call_to_return: false,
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

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl ValueFlowPlan {
    pub fn carriers_for_test(&self) -> &[ValueFlowCarrier] {
        &self.backbone.carriers
    }
    pub fn local_rules_for_test(&self) -> &[LocalFlowRule] {
        &self.backbone.local_rules
    }
    pub fn call_rules_for_test(&self) -> &[CallFlowRule] {
        &self.backbone.call_rules
    }
    pub fn fallback_profiles_for_test(&self) -> &[CallFallbackProfile] {
        &self.backbone.fallback_profiles
    }
    pub fn snapshot_procedures_for_test(&self) -> &[ProcedureHandle] {
        &self.backbone.snapshot_procedures
    }
    pub fn binding_pairs_for_test(&self) -> &[(CallSiteHandle, ProcedureHandle)] {
        &self.backbone.binding_pairs
    }
    pub fn call_binding_index_for_test(&self) -> &CallBindingIndex {
        &self.backbone.call_binding_index
    }
    pub fn payload_projections_for_test(&self) -> &[(ProcedureHandle, StableDigest)] {
        &self.backbone.payload_projections
    }
    pub fn discovery_status_for_test(&self) -> &SemanticInputStatus {
        &self.discovery_status
    }
    pub fn first_incomplete_cause_for_test(&self) -> &Option<ValueFlowIncompleteCause> {
        &self.first_incomplete_cause
    }
    pub fn snapshot_discoveries_for_test(&self) -> &[SnapshotDiscovery] {
        &self.backbone.snapshot_discoveries
    }
    pub fn snapshot_completeness_for_test(&self) -> &SnapshotCompletenessIndex {
        &self.backbone.snapshot_completeness
    }
    pub fn snapshot_selection_domains_for_test(
        &self,
    ) -> &[(OracleCallContext, Option<SemanticGapId>)] {
        &self.backbone.snapshot_selection_domains
    }
    pub fn non_snapshot_discovery_complete_for_test(&self) -> &bool {
        &self.non_snapshot_discovery_complete
    }
    pub fn retained_obligations_count_for_test(&self) -> usize {
        self.retained_obligations.len()
    }
    pub fn endpoint_discovery_complete_for_test(&self) -> &bool {
        &self.endpoint_discovery_complete
    }
    pub fn incomplete_binding_calls_for_test(&self) -> &[CallSiteHandle] {
        &self.backbone.incomplete_binding_calls
    }
    pub fn ambiguous_dispatch_for_test(&self) -> &bool {
        &self.ambiguous_dispatch
    }
    pub fn discovery_complete_for_test(&self) -> &bool {
        &self.discovery_complete
    }
    pub fn structural_discovery_complete_for_test(&self) -> &bool {
        &self.structural_discovery_complete
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl ValueFlowPlan {
    pub fn set_discovery_status_for_test(&mut self, status: SemanticInputStatus) {
        self.discovery_status = status;
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn is_global_root_for_test(root: &AccessPathRoot) -> bool {
    is_global_root(root)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl ValueFlowPlan {
    pub fn canonical_propagation_input_for_test(&self) -> Vec<u8> {
        self.canonical_propagation_input().0
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn compare_bindings_for_test(left: &CallBindings, right: &CallBindings) -> Ordering {
    compare_bindings(left, right)
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub type SnapshotProcedureCompletenessForTest = SnapshotProcedureCompleteness;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl ValueFlowPlan {
    pub fn payload_calls_for_test(
        &self,
    ) -> &[(
        CallSiteHandle,
        brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath,
    )] {
        &self.backbone.payload_calls
    }
}

/// Test hooks for the shared-backbone and activation-probe tests, which live
/// in `brokk-bifrost-flow` beside the client they drive.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
impl ValueFlowPlan {
    pub fn shares_backbone_for_test(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.backbone, &other.backbone)
    }

    pub fn set_endpoint_projections_for_test(&mut self, enabled: bool) {
        self.endpoint_projections = enabled;
    }

    pub fn source_lists_for_test(&self) -> &[Box<[ValueFlowSourceId]>] {
        &self.source_lists
    }

    pub fn set_source_lists_for_test(&mut self, lists: Box<[Box<[ValueFlowSourceId]>]>) {
        self.source_lists = lists;
    }

    pub fn source_list_keys_for_test(&self, id: ValueFlowSourceListId) -> Vec<&ValueFlowEventKey> {
        self.source_list_keys(id)
    }

    pub fn rules_sliced_for_test(&self) -> bool {
        self.backbone.rules_sliced
    }

    pub fn fallback_locations_eq_for_test(&self, other: &Self) -> bool {
        self.backbone.fallback_locations == other.backbone.fallback_locations
    }

    pub fn rebuild_sources_and_edge_kills_for_test(
        &self,
        sources: ValueFlowSources,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
        uncertain_field_stores: &HashSet<(ProgramPointHandle, u32)>,
        descriptor_field_stores: &HashSet<(ProgramPointHandle, u32)>,
    ) -> Result<Self, ValueFlowPlanError> {
        self.rebuild_sources_and_edge_kills(
            sources,
            edge_kills,
            uncertain_field_stores,
            descriptor_field_stores,
        )
    }

    pub fn with_replaced_sources_and_edge_kills_shared_for_test(
        &self,
        sources: ValueFlowSources,
        edge_kills: Vec<ValueFlowEdgeKillSpec>,
    ) -> Result<Self, ValueFlowPlanError> {
        self.with_replaced_sources_and_edge_kills_shared(sources, edge_kills)
    }

    /// Replace the local rules and rebuild their point index only.
    pub fn set_local_rules_for_test(&mut self, rules: Vec<LocalFlowRule>) {
        let backbone = Arc::make_mut(&mut self.backbone);
        backbone.local_rules = rules.into_boxed_slice();
        backbone.local_rule_point_index = build_local_rule_point_index(&backbone.local_rules);
    }

    /// Replace the local rules and recompute the fallback location index from
    /// them, leaving the call fallback profiles as they were.
    pub fn set_local_rules_and_fallback_locations_for_test(&mut self, rules: Vec<LocalFlowRule>) {
        self.set_local_rules_for_test(rules);
        let backbone = Arc::make_mut(&mut self.backbone);
        let components = build_carrier_components(backbone.carriers.len(), &backbone.local_rules);
        backbone.fallback_locations = build_fallback_location_index(
            &backbone.carriers,
            &backbone.carrier_ids,
            &components,
            &backbone.call_unwritable_globals,
        );
    }

    pub fn map_sink_specs_for_test(
        &mut self,
        mut map: impl FnMut(&ValueFlowSinkSpec) -> ValueFlowSinkSpec,
    ) {
        for sink in &mut Arc::make_mut(&mut self.backbone).sinks {
            sink.spec = map(&sink.spec);
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn project_carrier_for_test(
    carrier: &ValueFlowCarrier,
    suffix: &[AccessSelector],
    max_access_path: usize,
) -> Result<ValueFlowCarrier, ValueFlowPlanError> {
    project_carrier(carrier, suffix, max_access_path)
}
