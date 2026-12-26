//! Pure binding from selected compiled procedure summaries to reusable data-flow summaries.
//!
//! Selection and exact target resolution happen before this module. The binder consumes those
//! explicit results, verifies that they still agree, and never searches source or manufactures a
//! declaration from the compiled target's display strings.

use brokk_bifrost_analysis::analyzer::semantic_model::ReceiverAdjustmentModelExt;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::sync::Arc;

use brokk_bifrost_analysis::analyzer::canonical_hash::{CanonicalHasher, parse_lower_sha256};
use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmBudget, CfgAlgorithmRequest, DenseBidirectionalGraph, strongly_connected_components,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    CallSiteHandle, DeclarationLocator, DispatchBoundary, OracleRelationOwner, ProcedureHandle,
    SemanticArtifactKey, SemanticLocator, SemanticRole, StableDigest, UnmaterializedExternalTarget,
    authored_procedure_target_identity_for_pack, is_unmaterialized_external_artifact,
};
use brokk_bifrost_core::cancellation::CancellationToken;
use brokk_bifrost_core::hash::{HashMap, HashSet, map_with_capacity};
use brokk_bifrost_flow_api::dataflow::{reusable_summary::*, summary_key::*};

use brokk_bifrost_analysis::analyzer::semantic_model::{
    CompiledAtomicOperation, CompiledConcurrencyEffect, CompiledCondWaiters, CompiledLockCondition,
    CompiledLockMode, CompiledProcedureSummary, CompiledProcedureTarget, CompiledSummaryEffect,
    CompiledSummaryExitKind, CompiledSummaryInput, CompiledSummaryLocationKind,
    CompiledSummaryOutput, CompiledSummaryPort, CompiledSummaryTransfer, CompiledSyncMapOperation,
    CompiledTaskSpawnCondition, Completeness, PROCEDURE_SUMMARY_SUPPORTED_CONTRACT_VERSIONS,
    ProcedureSummaryApplicability, ProcedureSummaryMatch, ResolvedActiveSemanticModels,
    SemanticModelMatchDisposition, activated_procedure_summary_flow_claims_agree,
    compiled_summary_callee_ids,
};

const LOCATION_KEY_DOMAIN: &[u8] = b"bifrost.semantic-model.procedure-summary.location.v1";
const EVENT_KEY_DOMAIN: &[u8] = b"bifrost.semantic-model.procedure-summary.event.v1";
const CONCURRENCY_EVENT_KEY_DOMAIN: &[u8] =
    b"bifrost.semantic-model.procedure-summary.concurrency-event.v1";
const MODEL_UNPROVEN_REASON: &str = "external semantic model row is not source-backed proof";
const MODEL_INCOMPLETE_REASON: &str = "external semantic model summary is partial";

/// Whether an exact local builtin transfer may replace this summary's value
/// flows. Other effects remain independent: absence is usable only when the
/// effect dimension is complete, and operational/dependency stops never turn
/// into a content-only proof. Target identity and model applicability are the
/// caller's separate responsibility.
pub fn closed_call_may_replace_summary_flows(summary: &SemanticProcedureSummary) -> bool {
    matches!(
        summary.coverage().state(SummaryDimension::Effect),
        SummaryDimensionState::Complete
    ) && summary.effects().is_empty()
        // A local list certificate covers scalar inputs and outputs and its
        // explicitly named slots. It does not certify member projections,
        // heap/capture state, or identity of the returned object's contents.
        && [
            SummaryDimension::AccessPath,
            SummaryDimension::Protocol,
            SummaryDimension::Callback,
        ]
        .into_iter()
        .all(|dimension| {
            !matches!(
                summary.coverage().state(dimension),
                SummaryDimensionState::Incomplete(_)
            )
        })
        && summary.transfers().iter().all(|transfer| {
            matches!(transfer.input(), SummaryPort::Receiver | SummaryPort::Parameter(_))
                && matches!(
                    transfer.exit().port(),
                    SummaryPort::NormalReturn | SummaryPort::ExceptionalReturn
                )
                && !transfer.preserves_member_contents()
        })
        && summary.completeness().reasons().iter().all(|reason| {
            !matches!(
                reason,
                SummaryIncompleteReason::Cancelled
                    | SummaryIncompleteReason::BudgetExceeded(_)
                    | SummaryIncompleteReason::DependencyIncomplete(_)
            )
        })
}

#[doc(hidden)]
pub fn unique_semantic_summary<'a, ArtifactHasher, DeclarationHasher>(
    by_artifact: &std::collections::HashMap<
        SemanticArtifactKey,
        std::collections::HashMap<DeclarationLocator, usize, DeclarationHasher>,
        ArtifactHasher,
    >,
    summaries: &[&'a SemanticProcedureSummary],
    procedure: &ProcedureHandle,
) -> Option<&'a SemanticProcedureSummary>
where
    ArtifactHasher: std::hash::BuildHasher,
    DeclarationHasher: std::hash::BuildHasher,
{
    let index = by_artifact
        .get(procedure.artifact().key())?
        .get(procedure.semantics().locator().declaration())?;
    summaries.get(*index).copied()
}

/// Explicit receiver metadata for one exact bound procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ExactProcedureSummaryReceiver;

/// Explicit zero-based formal parameter metadata for one exact bound procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExactProcedureSummaryParameter {
    ordinal: u32,
}

impl ExactProcedureSummaryParameter {
    pub const fn new(ordinal: u32) -> Self {
        Self { ordinal }
    }

    pub const fn ordinal(self) -> u32 {
        self.ordinal
    }
}

/// Exact receiver and formal-parameter shape observed by the target resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactProcedureSummaryBoundary {
    receiver: Option<ExactProcedureSummaryReceiver>,
    parameters: Box<[ExactProcedureSummaryParameter]>,
}

impl ExactProcedureSummaryBoundary {
    pub fn new(
        receiver: Option<ExactProcedureSummaryReceiver>,
        parameters: Vec<ExactProcedureSummaryParameter>,
    ) -> Self {
        Self {
            receiver,
            parameters: parameters.into_boxed_slice(),
        }
    }

    pub const fn receiver(&self) -> Option<ExactProcedureSummaryReceiver> {
        self.receiver
    }

    pub fn parameters(&self) -> &[ExactProcedureSummaryParameter] {
        &self.parameters
    }
}

/// Resolver-owned proof that one compiled target names one exact mounted procedure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactProcedureSummaryTargetBinding {
    summary_id: Box<str>,
    target: CompiledProcedureTarget,
    artifact: SemanticArtifactKey,
    procedure: SemanticLocator,
    boundary: ExactProcedureSummaryBoundary,
}

impl ExactProcedureSummaryTargetBinding {
    pub fn new(
        summary_id: impl Into<String>,
        target: CompiledProcedureTarget,
        artifact: SemanticArtifactKey,
        procedure: SemanticLocator,
        boundary: ExactProcedureSummaryBoundary,
    ) -> Self {
        Self {
            summary_id: summary_id.into().into_boxed_str(),
            target,
            artifact,
            procedure,
            boundary,
        }
    }

    pub fn summary_id(&self) -> &str {
        &self.summary_id
    }

    pub const fn target(&self) -> &CompiledProcedureTarget {
        &self.target
    }

    pub const fn artifact(&self) -> &SemanticArtifactKey {
        &self.artifact
    }

    pub const fn procedure(&self) -> &SemanticLocator {
        &self.procedure
    }

    pub const fn boundary(&self) -> &ExactProcedureSummaryBoundary {
        &self.boundary
    }
}

pub use brokk_bifrost_flow_api::semantic_summary::ProcedureSummaryBindingError;

#[doc(hidden)]
pub struct PartitionedUnmaterializedSummaryFamily<'a> {
    pub order: usize,
    pub shard: Arc<brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelShard>,
    pub root_ids: HashSet<String>,
    pub admitted: Vec<AdmittedUnmaterializedSummary<'a>>,
}

/// One admitted call shape and its selected authored summary.
#[doc(hidden)]
pub type AdmittedUnmaterializedSummary<'a> = (
    ExternalSummaryCallIdentity,
    ExternalSummaryCallSlot,
    brokk_bifrost_analysis::analyzer::semantic_model::ActivatedProcedureSummary,
    brokk_bifrost_analysis::analyzer::semantic_model::UnmaterializedExternalSummaryCallShapeBinding,
    &'a UnmaterializedExternalTarget,
);

fn partition_admitted_unmaterialized_summary_families<'a>(
    active: &ResolvedActiveSemanticModels,
    admitted: Vec<AdmittedUnmaterializedSummary<'a>>,
) -> Vec<PartitionedUnmaterializedSummaryFamily<'a>> {
    let mut families = HashMap::<usize, PartitionedUnmaterializedSummaryFamily<'a>>::default();
    for item in admitted {
        let selected = &item.2;
        let family = match families.entry(Arc::as_ptr(&selected.shard) as usize) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Ok(order) = active.procedure_summary_shard_order(&selected.shard) else {
                    continue;
                };
                entry.insert(PartitionedUnmaterializedSummaryFamily {
                    order,
                    shard: Arc::clone(&selected.shard),
                    root_ids: HashSet::default(),
                    admitted: Vec::new(),
                })
            }
        };
        family.root_ids.insert(selected.record.id.clone());
        family.admitted.push(item);
    }
    let mut families = families.into_values().collect::<Vec<_>>();
    families.sort_unstable_by_key(|family| family.order);
    families
}

#[cfg(test)]
thread_local! {
    pub(crate) static LOWER_OCCURRENCE_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[doc(hidden)]
pub struct LoweredUnmaterializedSummary {
    pub record_id: String,
    pub target: ExternalSummaryTarget,
    pub summary: SemanticProcedureSummary,
    pub authorizations: Vec<CallAuthorizedUnmaterializedSummaryBinding>,
}

/// Lower each selected declaration at every resolver-owned formal locator.
#[doc(hidden)]
pub fn lower_unmaterialized_summary_family_by_formal_locator<'a>(
    payload: &[Arc<CompiledProcedureSummary>],
    root_ids: impl IntoIterator<Item = &'a str>,
    shard: &Arc<brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelShard>,
    admitted: &[AdmittedUnmaterializedSummary<'_>],
    root_artifact: &SemanticArtifactKey,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<Vec<LoweredUnmaterializedSummary>, ProcedureSummaryBindingError> {
    let by_id = payload
        .iter()
        .map(|summary| (summary.id.as_str(), summary))
        .collect::<HashMap<_, _>>();
    let mut pending = root_ids.into_iter().map(str::to_owned).collect::<Vec<_>>();
    let mut selected_ids = HashSet::default();
    let mut reverse = HashMap::<String, Vec<String>>::default();
    while let Some(id) = pending.pop() {
        if !selected_ids.insert(id.clone()) {
            continue;
        }
        let summary = by_id.get(id.as_str()).ok_or_else(|| {
            ProcedureSummaryBindingError::ActiveModelSelection {
                detail: format!(
                    "activated procedure-summary dependency `{id}` is missing from its payload"
                ),
            }
        })?;
        for child in compiled_summary_callee_ids(summary) {
            reverse
                .entry(child.to_owned())
                .or_default()
                .push(id.clone());
            pending.push(child.to_owned());
        }
    }
    type Authorization = (ExternalSummaryCallIdentity, ExternalSummaryCallSlot, brokk_bifrost_analysis::analyzer::semantic_model::UnmaterializedExternalSummaryCallShapeBinding);
    type FormalGroups<'a> =
        BTreeMap<SemanticLocator, (&'a UnmaterializedExternalTarget, Vec<Authorization>)>;
    let mut admitted_by_record = HashMap::<(&str, &str), FormalGroups<'_>>::default();
    for (call, slot, selected, binding, target) in admitted {
        #[cfg(test)]
        LOWER_OCCURRENCE_VISITS.with(|visits| visits.set(visits.get() + 1));
        if !Arc::ptr_eq(&selected.shard, shard)
            || target.language().semantic_pack_label() != shard.manifest.language
        {
            continue;
        }
        let Some(summary) = by_id.get(selected.record.id.as_str()) else {
            continue;
        };
        if selected.record.model_id != summary.model_id
            || target.has_receiver() != summary.target.has_receiver
        {
            continue;
        }
        let Some((_owner, member)) = authored_procedure_target_identity_for_pack(
            &shard.manifest.language,
            shard.manifest.schema_version,
            &summary.target.path,
            &summary.target.symbol,
        ) else {
            return Err(ProcedureSummaryBindingError::TargetMismatch {
                summary_id: summary.id.clone(),
            });
        };
        if member != target.member() {
            continue;
        }
        let group = admitted_by_record
            .entry((summary.id.as_str(), summary.model_id.as_str()))
            .or_default()
            .entry(binding.formal_locator().clone())
            .or_insert_with(|| (*target, Vec::new()));
        group.1.push((*call, *slot, binding.clone()));
    }
    let mut unavailable = HashSet::default();
    let mut queue = Vec::new();
    for summary in payload
        .iter()
        .filter(|summary| selected_ids.contains(&summary.id))
    {
        let Some((_owner, _member)) = authored_procedure_target_identity_for_pack(
            &shard.manifest.language,
            shard.manifest.schema_version,
            &summary.target.path,
            &summary.target.symbol,
        ) else {
            return Err(ProcedureSummaryBindingError::TargetMismatch {
                summary_id: summary.id.clone(),
            });
        };
        let has_occurrence =
            admitted_by_record.contains_key(&(summary.id.as_str(), summary.model_id.as_str()));
        if !has_occurrence && unavailable.insert(summary.id.clone()) {
            queue.push(summary.id.clone());
        }
    }
    while let Some(id) = queue.pop() {
        for caller in reverse.get(&id).into_iter().flatten() {
            if unavailable.insert(caller.clone()) {
                queue.push(caller.clone());
            }
        }
    }
    let summaries = payload
        .iter()
        .filter(|summary| selected_ids.contains(&summary.id) && !unavailable.contains(&summary.id))
        .cloned()
        .collect::<Vec<_>>();
    if summaries.is_empty() {
        return Ok(Vec::new());
    }
    let mut nodes = Vec::new();
    let mut groups = BTreeMap::<ExternalSummaryTarget, (String, Vec<Authorization>)>::new();
    for summary in &summaries {
        let by_formal = admitted_by_record
            .remove(&(summary.id.as_str(), summary.model_id.as_str()))
            .unwrap_or_default();
        if by_formal.is_empty() {
            return Err(ProcedureSummaryBindingError::MissingBinding {
                summary_id: summary.id.clone(),
            });
        }
        for (formal, (target, authorizations)) in by_formal {
            let locator =
                ExternalSummaryTarget::internal_summary_locator(&formal, &summary.model_id)
                    .ok_or_else(|| ProcedureSummaryBindingError::TargetMismatch {
                        summary_id: summary.id.clone(),
                    })?;
            let summary_target =
                ExternalSummaryTarget::from_locator(&locator).ok_or_else(|| {
                    ProcedureSummaryBindingError::TargetMismatch {
                        summary_id: summary.id.clone(),
                    }
                })?;
            let receiver = summary
                .target
                .has_receiver
                .then_some(ExactProcedureSummaryReceiver);
            let parameters = (0..summary.target.parameter_count)
                .map(ExactProcedureSummaryParameter::new)
                .collect();
            let binding = ExactProcedureSummaryTargetBinding::new(
                summary.id.clone(),
                summary.target.clone(),
                target.provenance_artifact_key(root_artifact),
                locator,
                ExactProcedureSummaryBoundary::new(receiver, parameters),
            );
            if groups
                .insert(summary_target.clone(), (summary.id.clone(), authorizations))
                .is_some()
            {
                return Err(ProcedureSummaryBindingError::ActiveModelSelection {
                    detail: "two procedure-summary records share one bound target".to_owned(),
                });
            }
            nodes.push((summary.as_ref(), binding));
        }
    }
    let mut lowered = Vec::with_capacity(groups.len());
    let set = lower_bound_nodes(&nodes, compatibility)?;
    for (target, summary) in set.entries() {
        let (record_id, authorizations) = groups.remove(target).ok_or_else(|| {
            ProcedureSummaryBindingError::ActiveModelSelection {
                detail: "lowered procedure summary lacks resolver-owned target aliases".to_owned(),
            }
        })?;
        lowered.push(LoweredUnmaterializedSummary {
            record_id,
            target: target.clone(),
            summary: summary.clone(),
            authorizations: authorizations
                .into_iter()
                .map(
                    |(call, slot, binding)| CallAuthorizedUnmaterializedSummaryBinding {
                        call,
                        slot,
                        binding,
                    },
                )
                .collect(),
        });
    }
    debug_assert!(groups.is_empty());
    Ok(lowered)
}

/// Select and bind the activated procedure summaries that model exact
/// unmaterialized external targets retained by dispatch.
///
/// The runtime owns target selection. This helper closes each selected
/// summary's authored dependency graph, verifies every actual call-shape alias
/// through the runtime's opaque binding, and then delegates lowering to the
/// same pure binder used by policy analysis.
/// Bind one selected implicit receiver call through the ordinary summary
/// compiler. The location comes from the exact declaration id, not a display
/// owner/member spelling. This creates no IR call site or persisted artifact.
pub fn bind_compiled_receiver_adjustment_summary(
    adjustment: &brokk_bifrost_analysis::analyzer::semantic_model::ReceiverAdjustment,
    summary: &Arc<CompiledProcedureSummary>,
    root_artifact: &SemanticArtifactKey,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<SemanticProcedureSummary, ProcedureSummaryBindingError> {
    if !adjustment.matches_summary(summary) {
        return Err(ProcedureSummaryBindingError::TargetMismatch {
            summary_id: summary.id.clone(),
        });
    }
    let locator = adjustment.summary_locator();
    let artifact = SemanticArtifactKey::new(
        locator.mount(),
        locator.path().clone(),
        locator.language(),
        root_artifact.revision(),
        root_artifact.adapter().clone(),
        root_artifact.ir_version(),
        root_artifact.configuration(),
        root_artifact.dependencies(),
    );
    let binding = ExactProcedureSummaryTargetBinding::new(
        summary.id.clone(),
        summary.target.clone(),
        artifact,
        locator,
        ExactProcedureSummaryBoundary::new(Some(ExactProcedureSummaryReceiver), Vec::new()),
    );
    let bound =
        bind_compiled_procedure_summaries(&[Arc::clone(summary)], vec![binding], compatibility)?;
    bound
        .entries()
        .next()
        .map(|(_, summary)| summary.clone())
        .ok_or_else(|| ProcedureSummaryBindingError::MissingBinding {
            summary_id: summary.id.clone(),
        })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmaterializedExternalCallOccurrence {
    pub call: ExternalSummaryCallIdentity,
    pub slot: ExternalSummaryCallSlot,
    pub target: UnmaterializedExternalTarget,
}

impl UnmaterializedExternalCallOccurrence {
    pub fn for_call(
        call: &CallSiteHandle,
        slot: ExternalSummaryCallSlot,
        target: UnmaterializedExternalTarget,
    ) -> Self {
        Self::for_identity(ExternalSummaryCallIdentity::for_call(call), slot, target)
    }

    #[doc(hidden)]
    pub fn for_identity(
        call: ExternalSummaryCallIdentity,
        slot: ExternalSummaryCallSlot,
        target: UnmaterializedExternalTarget,
    ) -> Self {
        Self { call, slot, target }
    }
}

pub fn unmaterialized_external_call_occurrences(
    boundaries: &[DispatchBoundary],
) -> Vec<UnmaterializedExternalCallOccurrence> {
    let mut result = Vec::new();
    for boundary in boundaries {
        for provenance in boundary.provenance.iter() {
            if let OracleRelationOwner::Dispatch(call) = provenance.owner() {
                for (slot, target) in [
                    (
                        ExternalSummaryCallSlot::Declared,
                        boundary.unmaterialized_external_target(),
                    ),
                    (
                        ExternalSummaryCallSlot::Executed,
                        boundary.executed_external_target(),
                    ),
                ] {
                    if let Some(target) = target {
                        result.push(UnmaterializedExternalCallOccurrence::for_call(
                            call,
                            slot,
                            target.clone(),
                        ));
                    }
                }
            }
        }
    }
    result
}

pub fn bind_active_unmaterialized_procedure_summaries(
    active: &ResolvedActiveSemanticModels,
    occurrences: &[UnmaterializedExternalCallOccurrence],
    root_artifact: &SemanticArtifactKey,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<Option<ExternalSemanticSummarySet>, ProcedureSummaryBindingError> {
    bind_unmaterialized_summary_matches(
        active,
        occurrences,
        root_artifact,
        compatibility,
        |target| {
            brokk_bifrost_analysis::analyzer::semantic_model::endpoint_projections::refuse_unvalidated_summary_match(
                active.procedure_summaries_for_external_target(target),
            )
        },
        brokk_bifrost_analysis::analyzer::semantic_model::endpoint_projections::refuse_unvalidated_summary_record,
    )
}

/// Bind paths only through the same immutable publication that admitted them.
pub fn bind_snapshot_unmaterialized_procedure_summaries(
    snapshot: &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelSnapshot,
    occurrences: &[UnmaterializedExternalCallOccurrence],
    root_artifact: &SemanticArtifactKey,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<Option<ExternalSemanticSummarySet>, ProcedureSummaryBindingError> {
    bind_unmaterialized_summary_matches(
        snapshot.active_models(),
        occurrences,
        root_artifact,
        compatibility,
        |target| snapshot.procedure_summaries_for_external_target(target),
        |shard, record| snapshot.admit_procedure_summary(shard, record),
    )
}

/// Select once per full target while retaining independent call authorizations.
#[doc(hidden)]
pub fn select_admitted_unmaterialized_summary_families<'a>(
    active: &ResolvedActiveSemanticModels,
    occurrences: &'a [UnmaterializedExternalCallOccurrence],
    mut select: impl FnMut(&'a UnmaterializedExternalTarget) -> ProcedureSummaryMatch,
) -> Result<Vec<PartitionedUnmaterializedSummaryFamily<'a>>, ProcedureSummaryBindingError> {
    let mut selected_by_target = HashMap::default();
    // Refuse the whole occurrence key when any arm refuses or disagrees.
    let mut grouped = BTreeMap::new();
    for occurrence in occurrences {
        let target = &occurrence.target;
        let cached = match selected_by_target.entry(target) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let matched = select(target);
                let selected = select_unmaterialized_flow_summary(&matched)?;
                let candidate = selected.and_then(|selected| {
                    selected
                        .bind_unmaterialized_call_shape(target)
                        .map(|binding| (selected.clone(), binding))
                });
                entry.insert(candidate)
            }
        };
        let candidate = cached
            .as_ref()
            .map(|(selected, binding)| (selected.clone(), binding.clone(), target));
        let key = (occurrence.call, target.locator().clone(), occurrence.slot);
        match grouped.entry(key) {
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(candidate);
            }
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let agrees = match (entry.get(), &candidate) {
                    (Some((left, lb, _)), Some((right, rb, _))) => {
                        Arc::ptr_eq(&left.shard, &right.shard)
                            && left.record.id == right.record.id
                            && lb == rb
                    }
                    _ => false,
                };
                if !agrees {
                    entry.insert(None);
                }
            }
        }
    }
    let admitted = grouped
        .into_iter()
        .filter_map(|((call, _, slot), candidate)| {
            candidate.map(|(selected, binding, target)| (call, slot, selected, binding, target))
        })
        .collect();
    Ok(partition_admitted_unmaterialized_summary_families(
        active, admitted,
    ))
}

fn bind_unmaterialized_summary_matches(
    active: &ResolvedActiveSemanticModels,
    occurrences: &[UnmaterializedExternalCallOccurrence],
    root_artifact: &SemanticArtifactKey,
    compatibility: ExternalSummaryCompatibilityKey,
    select: impl Fn(&UnmaterializedExternalTarget) -> ProcedureSummaryMatch,
    admit: impl Fn(
        &brokk_bifrost_analysis::analyzer::semantic_model::ActiveSemanticModelShard,
        &Arc<CompiledProcedureSummary>,
    ) -> Arc<CompiledProcedureSummary>,
) -> Result<Option<ExternalSemanticSummarySet>, ProcedureSummaryBindingError> {
    let families = select_admitted_unmaterialized_summary_families(active, occurrences, select)?;
    let mut aliases = Vec::new();
    let mut unmaterialized_summaries = Vec::new();
    for family in families {
        // An open family read leaves this family's targets unbound.
        let Ok(payload) = active
            .procedure_summary_family(&family.shard, family.root_ids.iter().map(String::as_str))
        else {
            continue;
        };
        let payload = payload
            .iter()
            .map(|record| admit(&family.shard, record))
            .collect::<Vec<_>>();
        for lowered in lower_unmaterialized_summary_family_by_formal_locator(
            &payload,
            family.root_ids.iter().map(String::as_str),
            &family.shard,
            &family.admitted,
            root_artifact,
            compatibility,
        )? {
            aliases.extend(lowered.authorizations);
            unmaterialized_summaries.push(lowered.summary);
        }
    }

    let chains = occurrences
        .iter()
        .map(|occurrence| &occurrence.target)
        .filter_map(|target| {
            target
                .receiver_adjustment_call
                .map(|call| (call, target.receiver_adjustments.clone()))
        })
        .collect::<Vec<_>>();
    let mut adjustments = chains
        .iter()
        .flat_map(|(_, steps)| steps.iter())
        .cloned()
        .collect::<Vec<_>>();
    adjustments.sort_unstable();
    adjustments.dedup();
    let mut implicit = Vec::new();
    for adjustment in adjustments {
        let matched = active.procedure_summaries_for(adjustment.summary_target());
        let [selected] = matched.records.as_slice() else {
            return Err(ProcedureSummaryBindingError::ActiveModelSelection {
                detail: "receiver adjustment lost its selected exact summary".to_owned(),
            });
        };
        if matched.disposition != SemanticModelMatchDisposition::Unique
            || matched.applicability != ProcedureSummaryApplicability::Complete
        {
            return Err(ProcedureSummaryBindingError::ActiveModelSelection {
                detail: "receiver adjustment summary selection is incomplete".to_owned(),
            });
        }
        implicit.push(bind_compiled_receiver_adjustment_summary(
            &adjustment,
            &selected.record,
            root_artifact,
            compatibility,
        )?);
    }
    if aliases.is_empty() && implicit.is_empty() {
        return Ok(None);
    }
    ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
        implicit,
        unmaterialized_summaries,
        aliases,
        compatibility,
    )
    .and_then(|set| set.with_receiver_adjustments(chains))
    .map(Some)
    .map_err(|source| ProcedureSummaryBindingError::InvalidSummarySet { source })
}

fn select_unmaterialized_flow_summary(
    matched: &ProcedureSummaryMatch,
) -> Result<
    Option<&brokk_bifrost_analysis::analyzer::semantic_model::ActivatedProcedureSummary>,
    ProcedureSummaryBindingError,
> {
    if matched.applicability
        != brokk_bifrost_analysis::analyzer::semantic_model::ProcedureSummaryApplicability::Complete
    {
        // Keep the unresolved call boundary and any partial findings. An
        // existing model with incomplete applicability cannot close it.
        return Ok(None);
    }
    match matched.disposition {
        // Open always comes with Incomplete applicability, handled above.
        SemanticModelMatchDisposition::Open(_) => Ok(None),
        SemanticModelMatchDisposition::Empty if matched.records.is_empty() => Ok(None),
        SemanticModelMatchDisposition::Empty => {
            Err(ProcedureSummaryBindingError::ActiveModelSelection {
                detail: "empty procedure-summary lookup returned records".to_owned(),
            })
        }
        SemanticModelMatchDisposition::Unique => match matched.records.as_slice() {
            [selected] => Ok(brokk_bifrost_analysis::analyzer::semantic_model::compiled_summary_supports_flow_mapping(&selected.record, selected.actual_to_formal.as_deref()).then_some(selected)),
            _ => Err(ProcedureSummaryBindingError::ActiveModelSelection {
                detail: "unique procedure-summary lookup returned a non-unique record set"
                    .to_owned(),
            }),
        },
        SemanticModelMatchDisposition::Conflict => {
            let Some((first, rest)) = matched.records.split_first() else {
                return Err(ProcedureSummaryBindingError::ActiveModelSelection {
                    detail: "conflicting procedure-summary lookup returned no records".to_owned(),
                });
            };
            if rest.is_empty() {
                return Err(ProcedureSummaryBindingError::ActiveModelSelection {
                    detail: "conflicting procedure-summary lookup returned one record".to_owned(),
                });
            }
            Ok((brokk_bifrost_analysis::analyzer::semantic_model::compiled_summary_supports_flow_mapping(&first.record, first.actual_to_formal.as_deref())
                && rest.iter().all(|other| brokk_bifrost_analysis::analyzer::semantic_model::compiled_summary_supports_flow_mapping(&other.record, other.actual_to_formal.as_deref()) && activated_procedure_summary_flow_claims_agree(other, first)))
                .then_some(first))
        }
    }
}

/// Bind one already-selected compiled summary family to exact mounted procedures.
pub fn bind_compiled_procedure_summaries<T: std::borrow::Borrow<CompiledProcedureSummary>>(
    summaries: &[T],
    bindings: Vec<ExactProcedureSummaryTargetBinding>,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<ExternalSemanticSummarySet, ProcedureSummaryBindingError> {
    let mut records = summaries
        .iter()
        .map(std::borrow::Borrow::borrow)
        .collect::<Vec<_>>();
    records.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    if let Some(pair) = records.windows(2).find(|pair| pair[0].id == pair[1].id) {
        return Err(ProcedureSummaryBindingError::AmbiguousTarget {
            summary_id: pair[0].id.clone(),
        });
    }

    let mut bindings = bindings;
    bindings.sort_unstable_by(|left, right| left.summary_id.cmp(&right.summary_id));
    if let Some(pair) = bindings
        .windows(2)
        .find(|pair| pair[0].summary_id == pair[1].summary_id)
    {
        return Err(ProcedureSummaryBindingError::AmbiguousTarget {
            summary_id: pair[0].summary_id().to_owned(),
        });
    }

    let binding_by_id = bindings
        .iter()
        .map(|binding| (binding.summary_id(), binding))
        .collect::<HashMap<_, _>>();
    let mut nodes = Vec::with_capacity(records.len());
    for summary in &records {
        let binding = binding_by_id
            .get(summary.id.as_str())
            .copied()
            .ok_or_else(|| ProcedureSummaryBindingError::MissingBinding {
                summary_id: summary.id.clone(),
            })?;
        nodes.push((*summary, binding.clone()));
    }
    for binding in &bindings {
        if records
            .binary_search_by(|record| record.id.as_str().cmp(binding.summary_id()))
            .is_err()
        {
            return Err(ProcedureSummaryBindingError::UnknownBinding {
                summary_id: binding.summary_id().to_owned(),
            });
        }
    }
    lower_bound_nodes(&nodes, compatibility)
}

#[cfg(test)]
thread_local! {
    pub(crate) static BOUND_NODE_COUNTS: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

fn lower_bound_nodes(
    nodes: &[(
        &CompiledProcedureSummary,
        ExactProcedureSummaryTargetBinding,
    )],
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<ExternalSemanticSummarySet, ProcedureSummaryBindingError> {
    let records = nodes.iter().map(|(record, _)| *record).collect::<Vec<_>>();
    let bindings = nodes.iter().map(|(_, binding)| binding).collect::<Vec<_>>();
    let mut index_by_id = HashMap::default();
    for (index, record) in records.iter().enumerate() {
        index_by_id.entry(record.id.as_str()).or_insert(index);
    }
    let mut exact_targets = bindings.clone();
    exact_targets.sort_unstable_by(|left, right| {
        left.artifact
            .mount()
            .cmp(&right.artifact.mount())
            .then_with(|| left.artifact.path().cmp(right.artifact.path()))
            .then_with(|| left.artifact.language().cmp(&right.artifact.language()))
            .then_with(|| {
                left.procedure
                    .declaration()
                    .cmp(right.procedure.declaration())
            })
    });
    if let Some(pair) = exact_targets.windows(2).find(|pair| {
        pair[0].artifact.mount() == pair[1].artifact.mount()
            && pair[0].artifact.path() == pair[1].artifact.path()
            && pair[0].artifact.language() == pair[1].artifact.language()
            && pair[0].procedure.declaration() == pair[1].procedure.declaration()
    }) {
        return Err(ProcedureSummaryBindingError::AmbiguousTarget {
            summary_id: pair[1].summary_id().to_owned(),
        });
    }
    let mut identities = Vec::with_capacity(nodes.len());
    let mut origins = Vec::with_capacity(nodes.len());
    for (summary, binding) in nodes {
        verify_target(summary, binding, compatibility)?;
        let origin = external_origin(summary)?;
        identities.push(ProcedureSummaryIdentity::new(
            binding.artifact.clone(),
            binding.procedure.declaration().clone(),
            compatibility.schema(),
            compatibility.semantics(),
            compatibility.context(),
            compatibility.behavior(),
            SummaryOrigin::External(origin.clone()),
        ));
        origins.push(origin);
    }
    let graph = resolve_dependency_graph(&records, &index_by_id)?;
    let cancellation = CancellationToken::new();
    let mut budget = CfgAlgorithmBudget::default();
    let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
    #[cfg(test)]
    BOUND_NODE_COUNTS.with(|counts| {
        let (graphs, bodies) = counts.get();
        counts.set((graphs + 1, bodies));
    });
    let sccs = strongly_connected_components(&graph, &mut request)
        .map_err(|_| ProcedureSummaryBindingError::InvalidRecursion)?;
    build_summary_set(
        &records,
        &bindings,
        &identities,
        &origins,
        &graph,
        &sccs.components,
        &index_by_id,
        compatibility,
    )
}

fn verify_target(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<(), ProcedureSummaryBindingError> {
    let target = &summary.target;
    let exact_artifact_locator = binding.procedure.role() == SemanticRole::Procedure
        && binding.artifact.mount() == binding.procedure.mount()
        && binding.artifact.path() == binding.procedure.path()
        && binding.artifact.language() == binding.procedure.language();
    // A materialized external target's authored path must equal its artifact
    // path. A fully-qualified unmaterialized external target has no real artifact,
    // so its artifact path is the synthetic provenance sentinel; validate that
    // case by the canonical identity (language, owner, member, arity, receiver)
    // that the boundary and the summary already agreed on, and by the receiver
    // and parameter checks below, without weakening the materialized-path check
    // (#1978).
    let path_is_valid = is_unmaterialized_external_artifact(&binding.artifact)
        || target.path == binding.artifact.path().as_str();
    if binding.target != *target || !path_is_valid || !exact_artifact_locator {
        return Err(ProcedureSummaryBindingError::TargetMismatch {
            summary_id: summary.id.clone(),
        });
    }

    let mut ordinals = binding
        .boundary
        .parameters()
        .iter()
        .map(|parameter| parameter.ordinal())
        .collect::<Vec<_>>();
    ordinals.sort_unstable();
    let expected_count = usize::try_from(target.parameter_count).map_err(|_| {
        ProcedureSummaryBindingError::TargetMismatch {
            summary_id: summary.id.clone(),
        }
    })?;
    let exact_parameters = ordinals.len() == expected_count
        && ordinals
            .iter()
            .enumerate()
            .all(|(ordinal, actual)| u32::try_from(ordinal) == Ok(*actual));
    if binding.boundary.receiver().is_some() != target.has_receiver || !exact_parameters {
        return Err(ProcedureSummaryBindingError::TargetMismatch {
            summary_id: summary.id.clone(),
        });
    }
    // The compiled payload is authored against the semantic-pack wire
    // contract. `compatibility.schema()` identifies the lowered reusable
    // carrier and can advance independently when its internal representation
    // changes without changing authored pack bytes or meaning.
    if !PROCEDURE_SUMMARY_SUPPORTED_CONTRACT_VERSIONS.contains(&summary.contract_version)
        || binding.artifact.dependencies() != compatibility.dependencies()
    {
        return Err(ProcedureSummaryBindingError::IncompatibleCompatibilityKey {
            summary_id: summary.id.clone(),
        });
    }
    Ok(())
}

fn external_origin(
    summary: &CompiledProcedureSummary,
) -> Result<ExternalSummaryOrigin, ProcedureSummaryBindingError> {
    let content = parse_content_hash(&summary.content_sha256).ok_or_else(|| {
        ProcedureSummaryBindingError::InvalidContentHash {
            summary_id: summary.id.clone(),
        }
    })?;
    let model = ExternalSummaryModelId::new(summary.model_id.clone()).map_err(|source| {
        ProcedureSummaryBindingError::InvalidSummary {
            summary_id: summary.id.clone(),
            source,
        }
    })?;
    ExternalSummaryOrigin::new(
        model,
        content,
        summary.contract_version,
        summary.covers_overrides,
    )
    .map_err(|source| ProcedureSummaryBindingError::InvalidSummary {
        summary_id: summary.id.clone(),
        source,
    })
}

fn parse_content_hash(value: &str) -> Option<ExternalSummaryContentHash> {
    let bytes = parse_lower_sha256(value)?;
    Some(ExternalSummaryContentHash::from_digest(
        StableDigest::from_array(bytes),
    ))
}

fn resolve_dependency_graph(
    records: &[&CompiledProcedureSummary],
    index_by_id: &HashMap<&str, usize>,
) -> Result<ProcedureDependencyGraph, ProcedureSummaryBindingError> {
    let mut dependencies = vec![Vec::new(); records.len()];
    for (caller, summary) in records.iter().enumerate() {
        for callee in compiled_summary_callee_ids(summary) {
            dependencies[caller].push(if callee == summary.id {
                caller
            } else {
                resolve_callee_index(summary, callee, index_by_id)?
            });
        }
        dependencies[caller].sort_unstable();
        dependencies[caller].dedup();
    }
    Ok(ProcedureDependencyGraph::new(dependencies))
}

fn resolve_callee_index(
    summary: &CompiledProcedureSummary,
    callee_id: &str,
    index_by_id: &HashMap<&str, usize>,
) -> Result<usize, ProcedureSummaryBindingError> {
    index_by_id
        .get(callee_id)
        .copied()
        .ok_or_else(|| ProcedureSummaryBindingError::UnboundCallee {
            summary_id: summary.id.clone(),
            callee_id: callee_id.to_owned(),
        })
}

#[allow(clippy::too_many_arguments)]
fn build_summary_set(
    records: &[&CompiledProcedureSummary],
    bindings: &[&ExactProcedureSummaryTargetBinding],
    identities: &[ProcedureSummaryIdentity],
    origins: &[ExternalSummaryOrigin],
    graph: &ProcedureDependencyGraph,
    components: &[Box<[usize]>],
    index_by_id: &HashMap<&str, usize>,
    compatibility: ExternalSummaryCompatibilityKey,
) -> Result<ExternalSemanticSummarySet, ProcedureSummaryBindingError> {
    let component_order = ProcedureDependencyComponentOrder::new(graph, components, records.len())
        .ok_or(ProcedureSummaryBindingError::InvalidRecursion)?;
    let component_by_node = &component_order.component_by_node;

    let mut key_by_node = vec![None::<ProcedureSummaryKey>; records.len()];
    let mut summaries = Vec::with_capacity(records.len());
    for &component in &component_order.components {
        let mut members = components[component].to_vec();
        members.sort_unstable();
        let recursive = members.len() > 1
            || graph.outgoing[members[0]]
                .iter()
                .any(|edge| graph.edges[*edge].1 == members[0]);
        let mut recursive_edges = Vec::new();
        for &caller in &members {
            for &edge in &graph.outgoing[caller] {
                let callee = graph.edges[edge].1;
                if component_by_node[callee] == component {
                    recursive_edges.push(SummaryRecursiveEdge::new(
                        identities[caller].clone(),
                        identities[callee].clone(),
                    ));
                }
            }
        }
        let mut external_keys = members
            .iter()
            .flat_map(|&member| {
                graph.outgoing[member].iter().filter_map(|&edge| {
                    let callee = graph.edges[edge].1;
                    (component_by_node[callee] != component).then(|| {
                        key_by_node[callee]
                            .clone()
                            .expect("dependency component emitted first")
                    })
                })
            })
            .collect::<Vec<_>>();
        external_keys.sort_unstable();
        external_keys.dedup();
        let recursive_group = recursive
            .then(|| {
                let member_identities = members
                    .iter()
                    .map(|&member| identities[member].clone())
                    .collect::<Vec<_>>();
                SummaryRecursiveGroupKey::from_closure(
                    &member_identities,
                    &recursive_edges,
                    &external_keys,
                )
            })
            .transpose()
            .map_err(|_| ProcedureSummaryBindingError::InvalidRecursion)?;

        for &member in &members {
            let dependencies = dependency_keys(
                member,
                component,
                graph,
                component_by_node,
                identities,
                &key_by_node,
            );
            let key = ProcedureSummaryKey::try_new(
                identities[member].clone(),
                &dependencies,
                recursive_group,
            )
            .map_err(|source| invalid_summary(records[member], source))?;
            key_by_node[member] = Some(key);
        }

        for &member in &members {
            let summary = records[member];
            let binding = bindings[member];
            let dependencies = dependency_keys(
                member,
                component,
                graph,
                component_by_node,
                identities,
                &key_by_node,
            );
            let locations = bind_locations(summary)?;
            let evidence = model_evidence(summary)?;
            let transfers = summary
                .transfers
                .iter()
                .map(|transfer| lower_transfer(summary, binding, &locations, transfer, &evidence))
                .collect::<Result<Vec<_>, _>>()?;
            let mut effects = summary
                .effects
                .iter()
                .map(|effect| {
                    lower_effect(
                        summary,
                        binding,
                        &locations,
                        effect,
                        &evidence,
                        &dependencies,
                        &key_by_node,
                        member,
                        index_by_id,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            effects.extend(
                summary
                    .concurrency_effects
                    .iter()
                    .enumerate()
                    .map(|(ordinal, effect)| {
                        lower_concurrency_effect(
                            summary, binding, &locations, ordinal, effect, &evidence,
                        )
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            );
            let completeness = match summary.completeness {
                Completeness::Complete => SummaryCompleteness::Complete,
                Completeness::Partial | Completeness::Fenced => SummaryCompleteness::partial(vec![
                    SummaryIncompleteReason::ExternalModelIncomplete(origins[member].content()),
                ])
                .map_err(|source| invalid_summary(summary, source))?,
            };
            let coverage_status = match &completeness {
                SummaryCompleteness::Complete => SummaryDimensionStatus::Complete,
                SummaryCompleteness::Partial(reasons) => {
                    SummaryDimensionStatus::incomplete(reasons.to_vec())
                        .map_err(|source| invalid_summary(summary, source))?
                }
            };
            let coverage_rows = vec![
                SummaryDimensionClaim::new(
                    SummaryDimension::ValueTransfer,
                    coverage_status.clone(),
                )
                .map_err(|source| invalid_summary(summary, source))?,
                SummaryDimensionClaim::new(SummaryDimension::Effect, coverage_status)
                    .map_err(|source| invalid_summary(summary, source))?,
            ];
            #[cfg(test)]
            BOUND_NODE_COUNTS.with(|counts| {
                let (graphs, bodies) = counts.get();
                counts.set((graphs, bodies + 1));
            });
            let lowered = SemanticProcedureSummary::try_new_with_coverage(
                key_by_node[member]
                    .clone()
                    .expect("member key created before lowering"),
                transfers,
                effects,
                dependencies,
                completeness,
                coverage_rows,
            )
            .map_err(|source| invalid_summary(summary, source))?;
            summaries.push(lowered);
        }
    }

    ExternalSemanticSummarySet::try_new(summaries, compatibility).map_err(|error| match error {
        ExternalSummarySetError::AmbiguousTarget
        | ExternalSummarySetError::InconsistentSummaryKey => {
            ProcedureSummaryBindingError::AmbiguousTarget {
                summary_id: "<structured target>".to_owned(),
            }
        }
        ExternalSummarySetError::IncompatibleSummary | ExternalSummarySetError::InferredSummary => {
            ProcedureSummaryBindingError::IncompatibleCompatibilityKey {
                summary_id: "<summary family>".to_owned(),
            }
        }
        ExternalSummarySetError::InvalidTargetAlias => {
            unreachable!("ordinary bound summary construction does not accept target aliases")
        }
    })
}

fn dependency_keys(
    member: usize,
    component: usize,
    graph: &ProcedureDependencyGraph,
    component_by_node: &[usize],
    identities: &[ProcedureSummaryIdentity],
    key_by_node: &[Option<ProcedureSummaryKey>],
) -> Vec<SummaryDependencyKey> {
    graph.outgoing[member]
        .iter()
        .map(|&edge| {
            let callee = graph.edges[edge].1;
            if component_by_node[callee] == component {
                SummaryDependencyKey::recursive(identities[callee].clone())
            } else {
                SummaryDependencyKey::complete(
                    key_by_node[callee]
                        .clone()
                        .expect("dependency component emitted first"),
                )
            }
        })
        .collect()
}

fn bind_locations(
    summary: &CompiledProcedureSummary,
) -> Result<
    HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    ProcedureSummaryBindingError,
> {
    let mut locations = map_with_capacity(summary.locations.len());
    for location in &summary.locations {
        if locations
            .insert(
                location.id.as_str(),
                (
                    location.location_kind,
                    SummaryLocationKey::from_digest(stable_record_key(
                        LOCATION_KEY_DOMAIN,
                        summary,
                        &location.id,
                    )),
                ),
            )
            .is_some()
        {
            return Err(ProcedureSummaryBindingError::UnsupportedLocationBinding {
                summary_id: summary.id.clone(),
                location_id: location.id.clone(),
            });
        }
    }
    Ok(locations)
}

fn model_evidence(
    summary: &CompiledProcedureSummary,
) -> Result<SummaryEvidence, ProcedureSummaryBindingError> {
    let incomplete = match summary.completeness {
        Completeness::Complete => Vec::new(),
        Completeness::Partial | Completeness::Fenced => vec![MODEL_INCOMPLETE_REASON.to_owned()],
    };
    SummaryEvidence::try_new(vec![MODEL_UNPROVEN_REASON.to_owned()], incomplete)
        .map_err(|source| invalid_summary(summary, source))
}

fn lower_transfer(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    locations: &HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    transfer: &CompiledSummaryTransfer,
    evidence: &SummaryEvidence,
) -> Result<SummaryTransfer, ProcedureSummaryBindingError> {
    let input = lower_input(summary, binding, &transfer.input)?;
    let kind = match transfer.exit_kind {
        CompiledSummaryExitKind::Normal => SummaryExitKind::Normal,
        CompiledSummaryExitKind::Exceptional => SummaryExitKind::Exceptional,
    };
    let output = lower_output(summary, binding, locations, &transfer.output)?;
    let exit =
        SummaryExit::try_new(kind, output).map_err(|source| invalid_summary(summary, source))?;
    let lowered = SummaryTransfer::try_new(input, exit, evidence.clone())
        .map_err(|source| invalid_summary(summary, source))?;
    Ok(
        if transfer
            .value_transfer
            .as_ref()
            .is_some_and(|profile| profile.kind.preserves_member_contents())
        {
            lowered.with_preserved_member_contents()
        } else {
            lowered
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn lower_effect(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    locations: &HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    effect: &CompiledSummaryEffect,
    evidence: &SummaryEvidence,
    dependencies: &[SummaryDependencyKey],
    key_by_node: &[Option<ProcedureSummaryKey>],
    caller: usize,
    index_by_id: &HashMap<&str, usize>,
) -> Result<SummaryEffect, ProcedureSummaryBindingError> {
    // A sanitize effect carries ports and labels, not an event. It removes the
    // named labels as the tainted value crosses the matching modeled transfer
    // (#1923); the taint client composes `TaintEdgeFunction::kill` from these
    // labels at the transfer seam.
    if let CompiledSummaryEffect::Sanitize {
        input,
        output,
        removes,
    } = effect
    {
        let key = SummaryEffectKey::sanitize(
            lower_input(summary, binding, input)?,
            lower_output(summary, binding, locations, output)?,
            removes.iter().map(String::as_str),
        );
        return Ok(SummaryEffect::new(key, evidence.clone()));
    }
    let event_name = match effect {
        CompiledSummaryEffect::Allocation { event, .. }
        | CompiledSummaryEffect::Call { event, .. }
        | CompiledSummaryEffect::Escape { event, .. }
        | CompiledSummaryEffect::UnknownCall { event, .. }
        | CompiledSummaryEffect::UnknownCallBoundary { event }
        | CompiledSummaryEffect::AmbiguousCall { event, .. } => event,
        CompiledSummaryEffect::Sanitize { .. } => unreachable!("sanitize handled above"),
    };
    let event =
        SummaryEventKey::from_digest(stable_record_key(EVENT_KEY_DOMAIN, summary, event_name));
    let key = match effect {
        CompiledSummaryEffect::Allocation { output, .. } => SummaryEffectKey::Allocation {
            event,
            output: lower_output(summary, binding, locations, output)?,
        },
        CompiledSummaryEffect::Call { callee, .. } => SummaryEffectKey::Call {
            event,
            callee: Box::new(find_dependency(
                summary,
                callee,
                dependencies,
                key_by_node,
                caller,
                index_by_id,
            )?),
            witness: None,
        },
        CompiledSummaryEffect::Escape { input, .. } => SummaryEffectKey::Escape {
            event,
            input: lower_input(summary, binding, input)?,
        },
        CompiledSummaryEffect::UnknownCall { input, .. } => SummaryEffectKey::UnknownCall {
            event,
            input: lower_input(summary, binding, input)?,
        },
        CompiledSummaryEffect::UnknownCallBoundary { .. } => {
            SummaryEffectKey::UnknownCallBoundary {
                event,
                external_call: None,
            }
        }
        CompiledSummaryEffect::Sanitize { .. } => unreachable!("sanitize handled above"),
        CompiledSummaryEffect::AmbiguousCall {
            input, candidates, ..
        } => {
            let candidates = candidates
                .iter()
                .map(|callee| {
                    find_dependency(
                        summary,
                        callee,
                        dependencies,
                        key_by_node,
                        caller,
                        index_by_id,
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            SummaryEffectKey::ambiguous_call(
                event,
                lower_input(summary, binding, input)?,
                candidates,
            )
            .map_err(|source| invalid_summary(summary, source))?
        }
    };
    Ok(SummaryEffect::new(key, evidence.clone()))
}

fn lower_concurrency_effect(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    locations: &HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    ordinal: usize,
    effect: &CompiledConcurrencyEffect,
    evidence: &SummaryEvidence,
) -> Result<SummaryEffect, ProcedureSummaryBindingError> {
    let mut hasher = CanonicalHasher::new(CONCURRENCY_EVENT_KEY_DOMAIN);
    hasher.field("model_id", summary.model_id.as_bytes());
    hasher.field("record_id", summary.id.as_bytes());
    hasher.field("canonical_ordinal", &ordinal.to_le_bytes());
    let event = SummaryEventKey::from_digest(StableDigest::from_array(hasher.finish()));
    let lower = |input| lower_input(summary, binding, input);
    let path = |input| lower(input).map(SummaryConcurrencyAccessPath::port);
    let model_port = |port| {
        lower_model_port(summary, binding, locations, port).map(SummaryConcurrencyAccessPath::port)
    };
    let identity = |input: &CompiledSummaryInput| match input {
        CompiledSummaryInput::Receiver { .. } => SummaryConcurrencySubjectIdentity::Backing,
        CompiledSummaryInput::Parameter { .. } => SummaryConcurrencySubjectIdentity::Value,
    };
    let effect = match effect {
        CompiledConcurrencyEffect::Unsupported { protocol } => {
            SummaryConcurrencyEffectKind::Unsupported {
                protocol: protocol.clone().into_boxed_str(),
            }
        }
        CompiledConcurrencyEffect::TaskSpawn {
            callable,
            group,
            condition,
            timer,
        } => SummaryConcurrencyEffectKind::TaskSpawn {
            callable: SummaryConcurrencyCallable::Boundary(lower(callable)?),
            target_coverage: SummaryConcurrencyTargetCoverage::Exhaustive,
            condition: match condition {
                Some(CompiledTaskSpawnCondition::CallResultTrue) => {
                    SummaryTaskSpawnCondition::CallResultTrue
                }
                None => SummaryTaskSpawnCondition::Unconditional,
            },
            group: group
                .as_ref()
                .map(|group| {
                    Ok(SummaryConcurrencyTaskGroup {
                        location: path(group)?,
                        identity: identity(group),
                    })
                })
                .transpose()?,
            timer: timer
                .as_ref()
                .map(|timer| {
                    lower_output(summary, binding, locations, timer)
                        .map(SummaryConcurrencyAccessPath::port)
                })
                .transpose()?,
        },
        CompiledConcurrencyEffect::TaskJoin { group } => SummaryConcurrencyEffectKind::TaskJoin {
            group: SummaryConcurrencyTaskGroup {
                location: path(group)?,
                identity: identity(group),
            },
        },
        CompiledConcurrencyEffect::OnceDo { once, callable } => {
            SummaryConcurrencyEffectKind::OnceDo {
                once: path(once)?,
                identity: identity(once),
                callable: SummaryConcurrencyCallable::Boundary(lower(callable)?),
                target_coverage: SummaryConcurrencyTargetCoverage::Exhaustive,
            }
        }
        CompiledConcurrencyEffect::SubtestRun { callable, group } => {
            SummaryConcurrencyEffectKind::SubtestRun {
                callable: SummaryConcurrencyCallable::Boundary(lower(callable)?),
                target_coverage: SummaryConcurrencyTargetCoverage::Exhaustive,
                group: SummaryConcurrencyTaskGroup {
                    location: path(group)?,
                    identity: identity(group),
                },
            }
        }
        CompiledConcurrencyEffect::SubtestParallel { receiver } => {
            SummaryConcurrencyEffectKind::SubtestParallel {
                receiver: path(receiver)?,
                identity: identity(receiver),
            }
        }
        CompiledConcurrencyEffect::SubtestCleanup { callable, group } => {
            SummaryConcurrencyEffectKind::SubtestCleanup {
                callable: SummaryConcurrencyCallable::Boundary(lower(callable)?),
                target_coverage: SummaryConcurrencyTargetCoverage::Exhaustive,
                group: SummaryConcurrencyTaskGroup {
                    location: path(group)?,
                    identity: identity(group),
                },
            }
        }
        CompiledConcurrencyEffect::LockAcquire { lock, mode, .. }
        | CompiledConcurrencyEffect::LockRelease { lock, mode } => {
            SummaryConcurrencyEffectKind::Lock {
                lock: path(lock)?,
                identity: identity(lock),
                operation: match effect {
                    CompiledConcurrencyEffect::LockAcquire { .. } => {
                        SummaryConcurrencyLockOperation::Acquire
                    }
                    CompiledConcurrencyEffect::LockRelease { .. } => {
                        SummaryConcurrencyLockOperation::Release
                    }
                    _ => unreachable!("the outer pattern accepts only lock effects"),
                },
                mode: match mode {
                    CompiledLockMode::Shared => SummaryConcurrencyLockMode::Shared,
                    CompiledLockMode::Exclusive => SummaryConcurrencyLockMode::Exclusive,
                },
                acquisition: match effect {
                    CompiledConcurrencyEffect::LockAcquire {
                        condition: Some(CompiledLockCondition::CallResultTrue),
                        ..
                    } => SummaryLockAcquisition::CallResultTrue,
                    _ => SummaryLockAcquisition::Unconditional,
                },
            }
        }
        CompiledConcurrencyEffect::WaitGroupAdd { group, delta } => {
            SummaryConcurrencyEffectKind::WaitGroupAdd {
                group: path(group)?,
                identity: identity(group),
                delta: SummaryConcurrencyInteger::Port(lower(delta)?),
            }
        }
        CompiledConcurrencyEffect::WaitGroupDone { group } => {
            SummaryConcurrencyEffectKind::WaitGroupDone {
                group: path(group)?,
                identity: identity(group),
            }
        }
        CompiledConcurrencyEffect::WaitGroupWait { group } => {
            SummaryConcurrencyEffectKind::WaitGroupWait {
                group: path(group)?,
                identity: identity(group),
            }
        }
        CompiledConcurrencyEffect::Atomic {
            location,
            operation,
        } => SummaryConcurrencyEffectKind::Atomic {
            location: path(location)?,
            operation: match operation {
                CompiledAtomicOperation::Load => SummaryConcurrencyAtomicOperation::Load,
                CompiledAtomicOperation::Store => SummaryConcurrencyAtomicOperation::Store,
                CompiledAtomicOperation::ReadModifyWrite => {
                    SummaryConcurrencyAtomicOperation::ReadModifyWrite
                }
            },
        },
        CompiledConcurrencyEffect::CondBind { condition, lock } => {
            SummaryConcurrencyEffectKind::CondBind {
                condition: SummaryConcurrencyAccessPath::port(lower_output(
                    summary, binding, locations, condition,
                )?),
                lock: path(lock)?,
            }
        }
        CompiledConcurrencyEffect::CondWait { condition } => {
            SummaryConcurrencyEffectKind::CondWait {
                condition: path(condition)?,
            }
        }
        CompiledConcurrencyEffect::CondNotify { condition, waiters } => {
            SummaryConcurrencyEffectKind::CondNotify {
                condition: path(condition)?,
                waiters: match waiters {
                    CompiledCondWaiters::One => SummaryConcurrencyCondWaiters::One,
                    CompiledCondWaiters::All => SummaryConcurrencyCondWaiters::All,
                },
            }
        }
        CompiledConcurrencyEffect::TimerStop { timer } => SummaryConcurrencyEffectKind::TimerStop {
            timer: path(timer)?,
            identity: identity(timer),
        },
        CompiledConcurrencyEffect::TimerReset { timer } => {
            SummaryConcurrencyEffectKind::TimerReset {
                timer: path(timer)?,
                identity: identity(timer),
            }
        }
        CompiledConcurrencyEffect::ChannelClose { channel, fresh } => {
            SummaryConcurrencyEffectKind::ChannelClose {
                channel: model_port(channel)?,
                identity: SummaryConcurrencySubjectIdentity::Backing,
                fresh: *fresh,
            }
        }
        CompiledConcurrencyEffect::ChannelCloseAsync { channel, fresh } => {
            SummaryConcurrencyEffectKind::ChannelCloseAsync {
                channel: model_port(channel)?,
                identity: SummaryConcurrencySubjectIdentity::Backing,
                fresh: *fresh,
            }
        }
        CompiledConcurrencyEffect::ChannelClosePropagate {
            source,
            target,
            target_fresh,
        } => SummaryConcurrencyEffectKind::ChannelClosePropagate {
            source: model_port(source)?,
            target: model_port(target)?,
            target_fresh: *target_fresh,
        },
        CompiledConcurrencyEffect::SyncMap {
            map,
            key,
            operation,
        } => SummaryConcurrencyEffectKind::SyncMap {
            map: path(map)?,
            identity: identity(map),
            key: key.as_ref().map(path).transpose()?,
            operation: match operation {
                CompiledSyncMapOperation::Store => SummaryConcurrencySyncMapOperation::Store,
                CompiledSyncMapOperation::Delete => SummaryConcurrencySyncMapOperation::Delete,
                CompiledSyncMapOperation::Clear => SummaryConcurrencySyncMapOperation::Clear,
                CompiledSyncMapOperation::Load => SummaryConcurrencySyncMapOperation::Load,
                CompiledSyncMapOperation::Range => SummaryConcurrencySyncMapOperation::Range,
                CompiledSyncMapOperation::LoadOrStore => {
                    SummaryConcurrencySyncMapOperation::LoadOrStore
                }
                CompiledSyncMapOperation::LoadAndDelete => {
                    SummaryConcurrencySyncMapOperation::LoadAndDelete
                }
                CompiledSyncMapOperation::Swap => SummaryConcurrencySyncMapOperation::Swap,
                CompiledSyncMapOperation::CompareAndSwap => {
                    SummaryConcurrencySyncMapOperation::CompareAndSwap
                }
                CompiledSyncMapOperation::CompareAndDelete => {
                    SummaryConcurrencySyncMapOperation::CompareAndDelete
                }
            },
        },
    };
    Ok(SummaryEffect::new(
        SummaryEffectKey::Concurrency(SummaryConcurrencyEffect::modeled(event, effect)),
        evidence.clone(),
    ))
}

fn find_dependency(
    summary: &CompiledProcedureSummary,
    callee_id: &str,
    dependencies: &[SummaryDependencyKey],
    key_by_node: &[Option<ProcedureSummaryKey>],
    caller: usize,
    index_by_id: &HashMap<&str, usize>,
) -> Result<SummaryDependencyKey, ProcedureSummaryBindingError> {
    let callee = if callee_id == summary.id {
        caller
    } else {
        resolve_callee_index(summary, callee_id, index_by_id)?
    };
    let identity = key_by_node[callee]
        .as_ref()
        .expect("callee key created before effect lowering")
        .identity();
    dependencies
        .iter()
        .find(|dependency| dependency.identity() == identity)
        .cloned()
        .ok_or_else(|| ProcedureSummaryBindingError::UnboundCallee {
            summary_id: summary.id.clone(),
            callee_id: callee_id.to_owned(),
        })
}

fn lower_input(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    input: &CompiledSummaryInput,
) -> Result<SummaryPort, ProcedureSummaryBindingError> {
    let root = match input {
        CompiledSummaryInput::Receiver { .. } if binding.boundary.receiver().is_some() => {
            Ok(SummaryPort::Receiver)
        }
        CompiledSummaryInput::Parameter { ordinal, .. }
            if binding
                .boundary
                .parameters()
                .iter()
                .any(|parameter| parameter.ordinal() == *ordinal) =>
        {
            Ok(SummaryPort::Parameter(*ordinal))
        }
        CompiledSummaryInput::Receiver { .. } | CompiledSummaryInput::Parameter { .. } => {
            Err(ProcedureSummaryBindingError::TargetMismatch {
                summary_id: summary.id.clone(),
            })
        }
    }?;
    Ok(root.projected(input.path()))
}

fn lower_output(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    locations: &HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    output: &CompiledSummaryOutput,
) -> Result<SummaryPort, ProcedureSummaryBindingError> {
    let root = match output {
        CompiledSummaryOutput::NormalReturn { .. } => Ok(SummaryPort::NormalReturn),
        CompiledSummaryOutput::IndexedNormalReturn { ordinal, .. } => {
            Ok(SummaryPort::IndexedNormalReturn(*ordinal))
        }
        CompiledSummaryOutput::ExceptionalReturn { .. } => Ok(SummaryPort::ExceptionalReturn),
        CompiledSummaryOutput::Receiver { .. } if binding.boundary.receiver().is_some() => {
            Ok(SummaryPort::Receiver)
        }
        CompiledSummaryOutput::Receiver { .. } => {
            Err(ProcedureSummaryBindingError::TargetMismatch {
                summary_id: summary.id.clone(),
            })
        }
        CompiledSummaryOutput::Capture { location, .. } => lower_location(
            summary,
            locations,
            location,
            CompiledSummaryLocationKind::Capture,
        )
        .map(SummaryPort::Capture),
        CompiledSummaryOutput::Heap { location, .. } => lower_location(
            summary,
            locations,
            location,
            CompiledSummaryLocationKind::Heap,
        )
        .map(SummaryPort::Heap),
    }?;
    Ok(root.projected(output.path()))
}

fn lower_model_port(
    summary: &CompiledProcedureSummary,
    binding: &ExactProcedureSummaryTargetBinding,
    locations: &HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    port: &CompiledSummaryPort,
) -> Result<SummaryPort, ProcedureSummaryBindingError> {
    match port {
        CompiledSummaryPort::Input { input } => lower_input(summary, binding, input),
        CompiledSummaryPort::Output { output } => lower_output(summary, binding, locations, output),
    }
}

fn lower_location(
    summary: &CompiledProcedureSummary,
    locations: &HashMap<&str, (CompiledSummaryLocationKind, SummaryLocationKey)>,
    location_id: &str,
    expected_kind: CompiledSummaryLocationKind,
) -> Result<SummaryLocationKey, ProcedureSummaryBindingError> {
    locations
        .get(location_id)
        .filter(|(actual_kind, _)| *actual_kind == expected_kind)
        .map(|(_, key)| *key)
        .ok_or_else(
            || ProcedureSummaryBindingError::UnsupportedLocationBinding {
                summary_id: summary.id.clone(),
                location_id: location_id.to_owned(),
            },
        )
}

fn stable_record_key(
    domain: &[u8],
    summary: &CompiledProcedureSummary,
    local_id: &str,
) -> StableDigest {
    let mut hasher = CanonicalHasher::new(domain);
    hasher.field("model_id", summary.model_id.as_bytes());
    hasher.field("record_id", summary.id.as_bytes());
    hasher.field("local_id", local_id.as_bytes());
    StableDigest::from_array(hasher.finish())
}

fn invalid_summary(
    summary: &CompiledProcedureSummary,
    source: SummaryValidationError,
) -> ProcedureSummaryBindingError {
    ProcedureSummaryBindingError::InvalidSummary {
        summary_id: summary.id.clone(),
        source,
    }
}

#[cfg(test)]
mod external_flow_selection_tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#22120: reuse external summary selection across identical call shapes")]
    fn issue_22120_selection_is_memoized_per_full_target() {
        use brokk_bifrost_analysis::analyzer::semantic::{SemanticLanguage, StableDigest};
        use brokk_bifrost_analysis::analyzer::semantic_model::{
            CatalogPackSourceKind, CompilerOptions, SemanticModelActivationEvidence, SourceFormat,
            compile_source, test_snapshot_from_compiled_pack_with_evidences,
        };
        use brokk_bifrost_core::analyzer::model::Language;
        use serde_json::json;
        let summaries = ["fetch", "other"].map(|name| json!({"id":format!("s.{name}"),"target":{"path":"fixture.go","symbol":format!("test.Owner.{name}(value)"),"has_receiver":false,"parameter_count":1},"completeness":"complete","transfers":[{"input":{"kind":"parameter","ordinal":0},"exit_kind":"normal","output":{"kind":"normal_return"}}],"effects":[]}));
        let source = json!({"schema_version":16,"pack_id":"test.22120.memo","version":"1.0.0","producer":{"name":"test","version":"1.0.0"},"language":"go","ecosystem":"go","compatibility":{"toolchains":[]},"provenance":{"source":"test"},"license":"NOASSERTION","completeness":"complete","safety":{"generated_code_only":false,"review_required":false},"shards":[{"id":"s","activation":[{}],"payload":{"kind":"procedure_summaries","summaries":summaries}}]});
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
        let target = |name| {
            UnmaterializedExternalTarget::new_modeled(
                "test.Owner",
                name,
                SemanticLanguage::Standard(Language::Go),
                1,
                false,
            )
            .unwrap()
        };
        let fetch = target("fetch");
        let missing = target("missing");
        let other = target("other");
        let mut occurrences = Vec::new();
        let call = |i: usize| {
            ExternalSummaryCallIdentity::from_digest(StableDigest::sha256(
                format!("call-{i}").as_bytes(),
            ))
        };
        for (range, target) in [(0..5, &fetch), (5..8, &missing), (8..10, &other)] {
            for i in range {
                occurrences.push(UnmaterializedExternalCallOccurrence::for_identity(
                    call(i),
                    ExternalSummaryCallSlot::Declared,
                    target.clone(),
                ));
            }
        }
        occurrences.push(UnmaterializedExternalCallOccurrence::for_identity(
            call(0),
            ExternalSummaryCallSlot::Declared,
            fetch.clone().with_target_identity_only(),
        ));
        let mut visits = HashMap::<UnmaterializedExternalTarget, usize>::default();
        let families = select_admitted_unmaterialized_summary_families(
            snapshot.active_models(),
            &occurrences,
            |target| {
                *visits.entry(target.clone()).or_default() += 1;
                snapshot.procedure_summaries_for_external_target(target)
            },
        )
        .unwrap();
        assert_eq!(visits.len(), 4, "{visits:?}");
        assert!(visits.values().all(|count| *count == 1), "{visits:?}");
        let admitted = families
            .iter()
            .flat_map(|family| &family.admitted)
            .map(|entry| entry.0)
            .collect::<std::collections::BTreeSet<_>>();
        let expected = (1..5)
            .chain(8..10)
            .map(call)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(admitted, expected);
        assert_eq!(
            families
                .iter()
                .map(|family| family.admitted.len())
                .sum::<usize>(),
            6
        );
        let error = select_admitted_unmaterialized_summary_families(
            snapshot.active_models(),
            &occurrences[..1],
            |_| {
                let mut malformed =
                    brokk_bifrost_analysis::analyzer::semantic_model::empty_procedure_match();
                malformed.disposition = SemanticModelMatchDisposition::Unique;
                malformed
            },
        );
        assert!(matches!(
            error,
            Err(ProcedureSummaryBindingError::ActiveModelSelection { .. })
        ));
    }

    fn summary() -> CompiledProcedureSummary {
        CompiledProcedureSummary {
            id: "same-record".to_owned(),
            model_id: "same-model".to_owned(),
            contract_version: 1,
            content_sha256: "a".repeat(64),
            target: CompiledProcedureTarget {
                path: "lib.rs".to_owned(),
                symbol: "module::target".to_owned(),
                has_receiver: false,
                variadic: false,
                parameter_count: 0,
                formals: Vec::new(),
            },
            completeness: Completeness::Complete,
            ordinary_heap_unchanged: false,
            no_concurrency_effects: false,
            covers_overrides: true,
            normal_continuation_absent: false,
            normal_result_count: Some(1),
            locations: Vec::new(),
            transfers: Vec::new(),
            transfer_partitions: Vec::new(),
            effects: Vec::new(),
            concurrency_effects: Vec::new(),
            returned_callables: Vec::new(),
            declared_effects: Vec::new(),
            subject_effects: Vec::new(),
            lifecycle_coverage: Vec::new(),
            preconditions: None,
            result_contracts: Vec::new(),
            result_use_obligations: Vec::new(),
            conditional_result_refinements: Vec::new(),
            conditional_indirect_writes: Vec::new(),
            normal_return_refinements: Vec::new(),
            normal_return_type_refinements: Vec::new(),
            class_decorator_identity: None,
        }
    }

    #[test]
    #[hardwon(
        "cfc6036c2611: fixed agreement that omitted the normal-continuation claim; this regression prevents conflicting flow summaries from being deduplicated."
    )]
    fn conflicting_flow_summaries_must_match_normal_continuation_claim() {
        let first = summary();
        let mut candidate = first.clone();
        candidate.normal_continuation_absent = true;

        assert_eq!(candidate.target, first.target);
        assert!(
            !brokk_bifrost_analysis::analyzer::semantic_model::compiled_flow_claims_agree(
                &first, &candidate
            )
        );
    }
}

#[derive(Debug)]
#[doc(hidden)]
pub struct ProcedureDependencyGraph {
    #[doc(hidden)]
    pub edges: Vec<(usize, usize)>,
    #[doc(hidden)]
    pub outgoing: Vec<Vec<usize>>,
    #[doc(hidden)]
    pub incoming: Vec<Vec<usize>>,
}

#[doc(hidden)]
pub struct ProcedureDependencyComponentOrder {
    #[doc(hidden)]
    pub component_by_node: Vec<usize>,
    #[doc(hidden)]
    pub components: Vec<usize>,
}

impl ProcedureDependencyComponentOrder {
    #[doc(hidden)]
    pub fn new(
        graph: &ProcedureDependencyGraph,
        components: &[Box<[usize]>],
        node_count: usize,
    ) -> Option<Self> {
        let mut component_by_node = vec![0usize; node_count];
        for (component, members) in components.iter().enumerate() {
            for &member in members.iter() {
                component_by_node[member] = component;
            }
        }
        let mut dependencies_by_component = vec![Vec::<usize>::new(); components.len()];
        for (component, members) in components.iter().enumerate() {
            for &member in members.iter() {
                dependencies_by_component[component].extend(
                    graph.outgoing[member]
                        .iter()
                        .map(|edge| component_by_node[graph.edges[*edge].1])
                        .filter(|&target| target != component),
                );
            }
            dependencies_by_component[component].sort_unstable();
            dependencies_by_component[component].dedup();
        }
        let mut dependents_by_component = vec![Vec::<usize>::new(); components.len()];
        for (dependent, dependencies) in dependencies_by_component.iter().enumerate() {
            for &dependency in dependencies {
                dependents_by_component[dependency].push(dependent);
            }
        }
        for dependents in &mut dependents_by_component {
            dependents.sort_unstable();
            dependents.dedup();
        }
        let mut remaining_dependencies = dependencies_by_component
            .iter()
            .map(Vec::len)
            .collect::<Vec<_>>();
        let mut ready = remaining_dependencies
            .iter()
            .enumerate()
            .filter_map(|(component, &remaining)| (remaining == 0).then_some(Reverse(component)))
            .collect::<BinaryHeap<_>>();
        let mut ordered_components = Vec::with_capacity(components.len());
        while let Some(Reverse(component)) = ready.pop() {
            ordered_components.push(component);
            for &dependent in &dependents_by_component[component] {
                let remaining = remaining_dependencies[dependent].checked_sub(1)?;
                remaining_dependencies[dependent] = remaining;
                if remaining_dependencies[dependent] == 0 {
                    ready.push(Reverse(dependent));
                }
            }
        }
        (ordered_components.len() == components.len()).then_some(Self {
            component_by_node,
            components: ordered_components,
        })
    }
}

impl ProcedureDependencyGraph {
    #[doc(hidden)]
    pub fn new(dependencies: Vec<Vec<usize>>) -> Self {
        let (edges, outgoing, incoming) =
            brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::dense_bidirectional_adjacency(
                dependencies.len(),
                dependencies
                    .iter()
                    .enumerate()
                    .flat_map(|(caller, callees)| {
                        callees.iter().map(move |&callee| (caller, callee))
                    }),
            );
        Self {
            edges,
            outgoing,
            incoming,
        }
    }
}

impl DenseBidirectionalGraph for ProcedureDependencyGraph {
    type Node = usize;
    type Edge = usize;

    fn node_count(&self) -> usize {
        self.outgoing.len()
    }

    fn node_at(&self, index: usize) -> Option<Self::Node> {
        brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::dense_usize_node_at(
            &self.outgoing,
            index,
        )
    }

    fn node_index(&self, node: Self::Node) -> Option<usize> {
        brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::dense_usize_node_index(
            &self.outgoing,
            node,
        )
    }

    fn successors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        self.outgoing[node]
            .iter()
            .copied()
            .map(|edge| (edge, self.edges[edge].1))
    }

    fn predecessors(
        &self,
        node: Self::Node,
    ) -> impl DoubleEndedIterator<Item = (Self::Edge, Self::Node)> + ExactSizeIterator + '_ {
        brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::dense_usize_predecessors(
            &self.incoming,
            &self.edges,
            node,
        )
    }

    fn edge_endpoints(&self, edge: Self::Edge) -> Option<(Self::Node, Self::Node)> {
        brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::dense_usize_edge_endpoints(
            &self.edges,
            edge,
        )
    }
}

/// Lower an admitted endpoint through the language's existing field identity.
/// No path interpretation is duplicated in policy or individual solvers.
pub fn project_summary_endpoint(
    procedure: &brokk_bifrost_analysis::analyzer::semantic::SemanticLocator,
    root: brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort,
    path: Option<&brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath>,
) -> Option<brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort> {
    let Some(path) = path else {
        return Some(root);
    };
    let support = brokk_bifrost_analysis::analyzer::languages::language_support(
        procedure.language().language(),
    )?;
    let selectors = path
        .iter()
        .map(|step| support.summary_endpoint_projection_selector(procedure, step))
        .collect::<Option<Vec<_>>>()?;
    let tail = if selectors.iter().any(|selector| {
        matches!(
            selector,
            brokk_bifrost_analysis::analyzer::semantic::partial_flow::HeapSelector::AnyIndex
        )
    }) {
        brokk_bifrost_analysis::analyzer::semantic::AccessPathTail::Summary
    } else {
        brokk_bifrost_analysis::analyzer::semantic::AccessPathTail::Exact
    };
    Some(
        brokk_bifrost_analysis::analyzer::semantic::partial_flow::PartialFlowPort::Heap {
            root: Box::new(root),
            selectors: selectors.into_boxed_slice(),
            tail,
        },
    )
}

/// Replace an exact component prefix while retaining the relative suffix.
/// The backward model reader and forward plan admission share this operation.
#[doc(hidden)]
pub fn substitute_projection_prefix<T: Clone + PartialEq>(
    observed: &[T],
    from: &[T],
    to: &[T],
) -> Option<Vec<T>> {
    observed
        .strip_prefix(from)
        .map(|suffix| to.iter().chain(suffix).cloned().collect())
}
