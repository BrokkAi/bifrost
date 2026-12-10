use std::{collections::BTreeSet, mem::size_of_val, sync::Arc};

use crate::dataflow::{
    PathQualityFrontier, SummaryEntry, SummaryWitness, SummaryWitnessError, SummaryWitnessStep,
    WitnessReconstructionLimits,
};
use crate::value_flow::{AuthoredArmClosure, ValueFlowSinkId};
use brokk_bifrost_analysis::analyzer::semantic::{OracleCallContext, SemanticLocator};

use brokk_bifrost_core::hash::HashMap;

use super::{SourceEventKey, TaintAnalysisPlan, TaintClassSet, TaintSummaryResult};

pub use brokk_bifrost_flow_api::taint::finding::{
    TaintAttributionBudget, TaintAttributionWork, TaintFindingCollectionLimits, TaintFindingError,
    TaintWitnessTruncationCause,
};

pub use brokk_bifrost_flow_lib::taint::finding::*;
#[derive(Debug)]
struct CollectionBudget<'a> {
    limits: TaintFindingCollectionLimits,
    witnesses: usize,
    witness_steps: usize,
    witness_expansions: usize,
    retained_witness_bytes: usize,
    truncated: bool,
    attribution: &'a mut TaintAttributionBudget,
    attribution_start: TaintAttributionWork,
}

impl CollectionBudget<'_> {
    fn attribution_limits(
        &self,
        candidate: &TaintAttributionWork,
        limits: WitnessReconstructionLimits,
    ) -> Option<WitnessReconstructionLimits> {
        let steps = limits
            .max_steps()
            .saturating_sub(candidate.steps)
            .min(self.attribution.remaining_steps());
        let expansions = limits
            .max_expansions()
            .saturating_sub(candidate.expansions)
            .min(self.attribution.remaining_expansions());
        WitnessReconstructionLimits::new(steps, expansions)
            .ok()
            .and_then(|limits| self.attribution.witness_grant(limits))
    }

    fn charge_attribution(
        &mut self,
        candidate: &mut TaintAttributionWork,
        reconstructed: &Result<SummaryWitness, SummaryWitnessError>,
        granted: WitnessReconstructionLimits,
    ) {
        let (steps, expansions) = match reconstructed {
            Ok(witness) => (
                witness.work().emitted_steps(),
                witness.work().evidence_expansions().max(1),
            ),
            // These lookups return before reconstruction starts. Charge the
            // attempt itself so disabled retention cannot evade the work bound.
            Err(
                SummaryWitnessError::RetentionDisabled | SummaryWitnessError::QualityNotRetained(_),
            ) => (0, 1),
            // Invalid evidence can fail after doing part of a walk. Its error
            // carries no work receipt, so charge its entire grant rather than
            // allow a failed batch to refund work before the next batch.
            Err(_) => {
                self.attribution.record_candidate_exhaustion();
                (granted.max_steps(), granted.max_expansions())
            }
        };
        candidate.attempts += 1;
        candidate.steps += steps;
        candidate.expansions += expansions;
        self.attribution
            .charge_witness_walk(steps, expansions, false);
    }

    /// Attribution has already used the transient path. Only retained evidence
    /// spends the collection's witness, step, expansion and byte allowance.
    fn retain_witness(
        &mut self,
        witness: &SummaryWitness,
        steps: usize,
        expansions: usize,
    ) -> bool {
        if self.witnesses == self.limits.max_witnesses
            || steps
                > self
                    .limits
                    .max_witness_steps
                    .saturating_sub(self.witness_steps)
            || expansions
                > self
                    .limits
                    .max_witness_expansions
                    .saturating_sub(self.witness_expansions)
            || witness.retained_bytes()
                > self
                    .limits
                    .max_retained_witness_bytes
                    .saturating_sub(self.retained_witness_bytes)
        {
            self.truncated = true;
            return false;
        }
        self.witnesses += 1;
        self.witness_steps += steps;
        self.witness_expansions += expansions;
        self.retained_witness_bytes += witness.retained_bytes();
        true
    }
}

/// Constructors for a report composed over partial flows instead of solved
/// by the IDE kernel. The public shape of the report is unchanged.
pub fn collect_taint_findings(
    plan: &TaintAnalysisPlan,
    result: TaintSummaryResult,
    max_origins_per_finding: usize,
    witness_limits: WitnessReconstructionLimits,
) -> Result<TaintFindingReport, TaintFindingError> {
    collect_taint_findings_with_limits(
        plan,
        result,
        max_origins_per_finding,
        witness_limits,
        TaintFindingCollectionLimits::new(
            usize::MAX,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        )?,
    )
}

pub fn collect_taint_findings_with_limits(
    plan: &TaintAnalysisPlan,
    result: TaintSummaryResult,
    max_origins_per_finding: usize,
    witness_limits: WitnessReconstructionLimits,
    collection_limits: TaintFindingCollectionLimits,
) -> Result<TaintFindingReport, TaintFindingError> {
    let mut attribution = TaintAttributionBudget::new(
        witness_limits
            .max_steps()
            .saturating_mul(collection_limits.max_findings),
        witness_limits
            .max_expansions()
            .saturating_mul(collection_limits.max_findings),
    );
    collect_taint_findings_with_attribution_budget(
        plan,
        result,
        max_origins_per_finding,
        witness_limits,
        collection_limits,
        &mut attribution,
    )
}

pub fn collect_taint_findings_with_attribution_budget(
    plan: &TaintAnalysisPlan,
    result: TaintSummaryResult,
    max_origins_per_finding: usize,
    witness_limits: WitnessReconstructionLimits,
    collection_limits: TaintFindingCollectionLimits,
    attribution: &mut TaintAttributionBudget,
) -> Result<TaintFindingReport, TaintFindingError> {
    collect_taint_findings_internal(
        plan,
        result,
        max_origins_per_finding,
        witness_limits,
        collection_limits,
        attribution,
        None,
    )
}

pub fn collect_taint_findings_with_model_receipts(
    plan: &TaintAnalysisPlan,
    result: TaintSummaryResult,
    max_origins_per_finding: usize,
    witness_limits: WitnessReconstructionLimits,
    collection_limits: TaintFindingCollectionLimits,
    attribution: &mut TaintAttributionBudget,
    receipts: &brokk_bifrost_flow_api::model_attribution::TaintModelReceiptInputs,
) -> Result<TaintFindingReport, TaintFindingError> {
    collect_taint_findings_internal(
        plan,
        result,
        max_origins_per_finding,
        witness_limits,
        collection_limits,
        attribution,
        Some(receipts),
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_taint_findings_internal(
    plan: &TaintAnalysisPlan,
    result: TaintSummaryResult,
    max_origins_per_finding: usize,
    witness_limits: WitnessReconstructionLimits,
    collection_limits: TaintFindingCollectionLimits,
    attribution: &mut TaintAttributionBudget,
    receipts: Option<&brokk_bifrost_flow_api::model_attribution::TaintModelReceiptInputs>,
) -> Result<TaintFindingReport, TaintFindingError> {
    if max_origins_per_finding == 0 {
        return Err(TaintFindingError::InvalidOriginLimit);
    }
    if !Arc::ptr_eq(plan.owner(), result.owner()) {
        return Err(TaintFindingError::PlanMismatch);
    }
    let mut findings = Vec::new();
    let attribution_start = attribution.work();
    let mut budget = CollectionBudget {
        limits: collection_limits,
        witnesses: 0,
        witness_steps: 0,
        witness_expansions: 0,
        retained_witness_bytes: 0,
        truncated: false,
        attribution,
        attribution_start,
    };
    let mut omitted_findings_lower_bound = 0usize;
    // Several meeting states of one sink can reach it along the same steps,
    // for example once through each dispatch arm of a call on the path.
    // Reconstructing a witness for each spends the retained-witness budget on
    // paths that add nothing to the finding (#14210). Visit each (sink,
    // meeting uncertainty)'s nondominated meetings in a first pass, so a
    // dominated meeting in the second pass usually finds a stronger finding
    // already collected and can skip its witness walk below. The order only
    // saves work; the skip itself checks the collected finding. The frontier
    // map is bounded by the plan's sink bindings, not by the solve.
    // The meeting a point value reports, if it reaches an accepted sink.
    let meeting = |index: usize| -> Result<_, TaintFindingError> {
        let point_value = &result.point_values()[index];
        let fact = *result
            .fact_result()
            .fact(point_value.fact())
            .ok_or(TaintFindingError::InvalidResult)?;
        let Some(sink) = fact.sink() else {
            return Ok(None);
        };
        let Some(binding) = plan.sink(sink) else {
            return Err(TaintFindingError::InvalidResult);
        };
        let value = result
            .value(point_value.value())
            .ok_or(TaintFindingError::InvalidResult)?;
        let classes = value.intersection(binding.accepted());
        if classes.is_empty() {
            return Ok(None);
        }
        // The solver's frontier describes retained transfers. Source/meeting
        // uncertainty is independent of those native steps and must also be
        // visible in the observed finding, as in source-qualified replay.
        let observation_quality = if fact.is_uncertain() {
            crate::dataflow::PathQuality::UNPROVEN_PARTIAL
        } else {
            crate::dataflow::PathQuality::PROVEN_COMPLETE
        };
        let mut path_qualities = PathQualityFrontier::default();
        for quality in point_value.path_qualities().iter() {
            path_qualities.insert(quality.conjoin(observation_quality));
        }
        Ok(Some((point_value, fact, sink, classes, path_qualities)))
    };
    let mut sink_frontiers: HashMap<(ValueFlowSinkId, bool), PathQualityFrontier> =
        HashMap::default();
    for index in 0..result.point_values().len() {
        if let Some((_, fact, sink, _, path_qualities)) = meeting(index)? {
            let frontier = sink_frontiers
                .entry((sink, fact.is_uncertain()))
                .or_default();
            for quality in path_qualities.iter() {
                frontier.insert(quality);
            }
        }
    }
    let on_frontier = |uncertain: bool, sink, path_qualities: &PathQualityFrontier| {
        let frontier = &sink_frontiers[&(sink, uncertain)];
        path_qualities
            .iter()
            .any(|quality| frontier.contains(quality))
    };
    for (pass, index) in [false, true]
        .into_iter()
        .flat_map(|pass| (0..result.point_values().len()).map(move |index| (pass, index)))
    {
        let Some((point_value, fact, sink, classes, path_qualities)) = meeting(index)? else {
            continue;
        };
        // The first pass visits frontier meetings, the second the rest.
        if on_frontier(fact.is_uncertain(), sink, &path_qualities) == pass {
            continue;
        }
        let mut model_receipt = result
            .model_receipt(point_value.value(), &classes)
            .ok_or(TaintFindingError::InvalidResult)?;
        if let Some(sink_receipt) = receipts.and_then(|inputs| inputs.sinks.get(&sink)) {
            model_receipt = brokk_bifrost_flow_api::model_attribution::model_receipt_merge(
                &model_receipt,
                sink_receipt,
                brokk_bifrost_flow_api::model_attribution::SUMMARY_RECEIPT_CAP,
            );
        }
        let sink_spec = plan
            .value_flow()
            .sink(sink)
            .ok_or(TaintFindingError::InvalidResult)?;
        let reached_entry = point_value.entry();
        let reached_entry_fact = *result
            .fact_result()
            .fact(reached_entry.entry_fact())
            .ok_or(TaintFindingError::InvalidResult)?;
        let entry_fact = fact.meeting_entry_fact().unwrap_or(reached_entry_fact);
        let entry_procedure = sink_spec.point().procedure().clone();
        let entry_point = entry_procedure
            .point_handle(entry_procedure.semantics().entry_point())
            .ok_or(TaintFindingError::InvalidResult)?;
        let entry = TaintFindingEntry::from_parts(entry_procedure, entry_point, entry_fact);
        let entry_carrier = entry_fact
            .carrier()
            .map(|carrier| {
                plan.value_flow()
                    .carrier_key(carrier)
                    .cloned()
                    .ok_or(TaintFindingError::InvalidResult)
            })
            .transpose()?;
        let key = TaintFindingKey::from_parts(
            plan.universe().hash(),
            plan.value_flow().root().artifact().key().clone(),
            sink_spec.key().clone(),
            point_locator(entry.point())?,
            entry_carrier,
            entry_fact.is_uncertain(),
            sink_spec.key().site().clone(),
            fact.is_uncertain(),
        );
        // A certain finding for this key whose evidence already names every
        // source of the plan with all of that source's classes and all of the
        // classes reached here, and which holds a path at least as strong, is
        // all this meeting could add: baseline origins are plan sources (taint
        // classes are labels, which several sources may share), so the walk
        // could name no new origin or class, and its paths are dominated. Keep
        // its receipt without walking a witness.
        if let Some(existing) = findings.iter_mut().find(|existing: &&mut TaintFinding| {
            existing.key() == &key
                && existing.origins().is_complete()
                && !existing.origins().evidence().is_empty()
                && plan.sources().iter().all(|source| {
                    existing.origins().evidence().iter().any(|evidence| {
                        evidence.origin() == source.origin()
                            && evidence.classes().intersection(source.classes())
                                == *source.classes()
                            && evidence.reached_classes().intersection(&classes) == classes
                    })
                })
                && existing
                    .origins()
                    .evidence()
                    .iter()
                    .all(TaintOriginFindingEvidence::has_certain_path)
                && classes.intersection(existing.classes()) == classes
                && path_qualities.iter().all(|quality| {
                    existing
                        .path_qualities()
                        .iter()
                        .any(|stronger| stronger.dominates(quality))
                })
        }) {
            existing.merge_model_receipt(&model_receipt);
            continue;
        }
        if findings.len() == budget.limits.max_findings {
            if let Some(existing) = findings
                .iter_mut()
                .find(|finding: &&mut TaintFinding| finding.key() == &key)
            {
                existing.merge_model_receipt(&model_receipt);
            } else {
                omitted_findings_lower_bound = omitted_findings_lower_bound.saturating_add(1);
            }
            budget.truncated = true;
            continue;
        }
        let origins = reconstruct_origins(
            plan,
            &result,
            point_value,
            &classes,
            max_origins_per_finding,
            witness_limits,
            &mut budget,
        )?;
        let certain_path = !fact.is_uncertain()
            && result.termination().is_fixed_point()
            && origins.is_complete()
            && !origins.evidence().is_empty()
            && origins
                .evidence()
                .iter()
                .all(|origin| origin.has_certain_path());
        let finding = TaintFinding::from_parts(
            model_receipt,
            key,
            sink,
            classes,
            entry,
            path_qualities,
            !fact.is_uncertain()
                && result.termination().is_fixed_point()
                && (result.is_complete()
                    || (result.coverage().unproven_edges().is_empty()
                        && result.coverage().partial_edges().is_empty()))
                && path_qualities.has_proven_path()
                || certain_path,
            (result.is_complete() && path_qualities.has_complete_path()) || certain_path,
            origins,
        );
        // Distinct summary entries can reach one sink with identical facts --
        // the resolved-call continuation edges (#1952) make that routine --
        // and an identical finding carries no additional information.
        if let Some(existing) = findings.iter_mut().find(|existing: &&mut TaintFinding| {
            existing.key() == finding.key()
                && existing.sink() == finding.sink()
                && existing.classes() == finding.classes()
                && existing.entry() == finding.entry()
                && existing.path_qualities() == finding.path_qualities()
                && existing.is_proven() == finding.is_proven()
                && existing.is_complete() == finding.is_complete()
                && existing.origins() == finding.origins()
        }) {
            existing.merge_model_receipt(finding.model_receipt());
            continue;
        }
        findings.push(finding);
    }
    findings.sort_by(|left, right| left.key().cmp(right.key()));
    Ok(TaintFindingReport::from_parts(
        result,
        findings.into_boxed_slice(),
        budget.truncated,
        omitted_findings_lower_bound,
        budget.witnesses,
        budget.witness_steps,
        budget.witness_expansions,
        budget.retained_witness_bytes,
        budget.attribution.work().since(budget.attribution_start),
    ))
}

/// The most caller contexts one finding's origin reconstruction replays.
///
/// Attribution has aggregate candidate and request work bounds, independent
/// of evidence retention. This additional cap bounds caller-context search, so a value entering a helper
/// that thousands of procedures call cannot make one finding's origin walk
/// scale with the call graph. Reaching it truncates the origin set, which the
/// projected finding reports; it never invents an origin and never hides one
/// already found.
const MAX_ORIGIN_CALLER_EXPANSIONS: usize = 64;

/// One reconstructed path whose entry fact was produced by a call.
///
/// `witness` runs from `entry`'s own seed to the sink. Prepending a replayed
/// incoming call witness -- which ends at exactly that seed -- yields the
/// caller-relative path. `chain` records the entries the walk already crossed,
/// so a recursive call graph cannot replay one cycle forever.
struct PendingCallerContext {
    entry: SummaryEntry,
    witness: Arc<SummaryWitness>,
    chain: Vec<SummaryEntry>,
}

impl PendingCallerContext {
    fn new(entry: SummaryEntry, witness: &Arc<SummaryWitness>) -> Self {
        let chain = vec![entry.clone()];
        Self {
            entry,
            witness: Arc::clone(witness),
            chain,
        }
    }

    fn extended(previous: &Self, entry: SummaryEntry, witness: &Arc<SummaryWitness>) -> Self {
        let mut chain = previous.chain.clone();
        chain.push(entry.clone());
        Self {
            entry,
            witness: Arc::clone(witness),
            chain,
        }
    }
}

/// Whether `entry`'s fact is the distinguished zero fact the solve seeds with.
fn entry_fact_is_zero(
    result: &TaintSummaryResult,
    entry: &SummaryEntry,
) -> Result<bool, TaintFindingError> {
    result
        .fact_result()
        .fact(entry.entry_fact())
        .map(|fact| fact.is_zero())
        .ok_or(TaintFindingError::InvalidResult)
}

/// Attribute every source that generates taint along `steps` to `witness`.
///
/// `source_contribution` replays each selected source from the zero value at
/// its own observation point and checks the resulting output fact against the
/// witness step. This also attributes a source that regenerates a taint class
/// on a path whose input fact already carries taint. Nothing else is
/// consulted: the origin is the solver's own generation step, never a name or
/// a spelling.
#[allow(clippy::too_many_arguments)]
fn collect_step_origins(
    plan: &TaintAnalysisPlan,
    result: &TaintSummaryResult,
    problem: &super::TaintFlowProblem<'_>,
    classes: &TaintClassSet,
    limit: usize,
    call_context: &OracleCallContext,
    steps: &[SummaryWitnessStep],
    witness: &Arc<SummaryWitness>,
    origins: &mut BTreeSet<SourceEventKey>,
    evidence: &mut Vec<(
        SourceEventKey,
        TaintClassSet,
        TaintClassSet,
        Vec<Arc<SummaryWitness>>,
    )>,
    origin_truncated: &mut bool,
) -> Result<(), TaintFindingError> {
    let mut demanded = classes
        .iter_dense()
        .map(|class| {
            let mut singleton = plan.universe().empty_set();
            singleton.insert_dense(class);
            (class, singleton)
        })
        .collect::<Vec<_>>();
    for step in steps.iter().rev() {
        let input = result
            .fact_result()
            .fact(step.input_fact())
            .copied()
            .ok_or(TaintFindingError::InvalidResult)?;
        let output = result
            .fact_result()
            .fact(step.output_fact())
            .copied()
            .ok_or(TaintFindingError::InvalidResult)?;
        for source in plan.sources().iter().filter(|source| {
            plan.value_flow()
                .source(source.source())
                .is_some_and(|spec| spec.point() == step.source())
        }) {
            let immediate =
                problem.source_contribution(source.source(), output, call_context, step);
            let mut contribution = plan.universe().empty_set();
            let mut reached_classes = plan.universe().empty_set();
            for (reached, required_here) in &demanded {
                let contributing = immediate.intersection(required_here);
                if !contributing.is_empty() {
                    contribution.union_with(&contributing);
                    reached_classes.insert_dense(*reached);
                }
            }
            if contribution.is_empty() {
                continue;
            }
            origins.insert(source.origin().clone());
            match evidence
                .iter_mut()
                .find(|(origin, _, _, _)| origin == source.origin())
            {
                Some((_, retained_classes, retained_reached, retained_witnesses)) => {
                    *retained_classes = retained_classes.union(&contribution);
                    *retained_reached = retained_reached.union(&reached_classes);
                    if !retained_witnesses.contains(witness) {
                        retained_witnesses.push(Arc::clone(witness));
                    }
                }
                None => evidence.push((
                    source.origin().clone(),
                    contribution,
                    reached_classes,
                    vec![Arc::clone(witness)],
                )),
            }
            if origins.len() > limit {
                let removed = origins
                    .pop_last()
                    .expect("an over-limit origin set is nonempty");
                evidence.retain(|(origin, _, _, _)| origin != &removed);
                *origin_truncated = true;
            }
        }
        let preimages =
            problem.witness_step_preimages(input, output, call_context, step, &demanded);
        for ((_, classes), preimage) in demanded.iter_mut().zip(preimages) {
            *classes = preimage;
        }
    }
    Ok(())
}

fn reconstruct_origins(
    plan: &TaintAnalysisPlan,
    result: &TaintSummaryResult,
    point_value: &crate::dataflow::IdePointValue,
    classes: &TaintClassSet,
    limit: usize,
    witness_limits: WitnessReconstructionLimits,
    budget: &mut CollectionBudget<'_>,
) -> Result<TaintOriginStatus, TaintFindingError> {
    let meeting = result
        .fact_result()
        .fact(point_value.fact())
        .copied()
        .ok_or(TaintFindingError::InvalidResult)?;
    let sink = meeting
        .sink()
        .and_then(|sink| plan.value_flow().sink(sink))
        .ok_or(TaintFindingError::InvalidResult)?;
    let reached = result
        .fact_result()
        .reached()
        .iter()
        .find(|reached| {
            reached.entry() == point_value.entry()
                && reached.point() == point_value.point()
                && reached.fact() == point_value.fact()
        })
        .ok_or(TaintFindingError::InvalidResult)?;
    let mut origins = BTreeSet::new();
    let mut evidence = Vec::<(
        SourceEventKey,
        TaintClassSet,
        TaintClassSet,
        Vec<Arc<SummaryWitness>>,
    )>::new();
    let mut origin_truncated = false;
    let mut witness_unavailable = false;
    let mut witness_truncated = false;
    let mut witness_truncation_cause = None::<TaintWitnessTruncationCause>;
    let mut pending_callers = Vec::<PendingCallerContext>::new();
    let mut candidate = TaintAttributionWork::default();
    let problem = super::TaintFlowProblem::new(plan)
        .with_caller_conversions(result.fact_result().caller_conversions())
        .with_closed_call_eligible(result.fact_result().closed_call_eligible());
    for quality in point_value.path_qualities().iter() {
        // One reached fact is routinely derived along several paths, and two
        // paths can generate it from different sources, so the origin set is
        // the union over every retained derivation rather than a property of
        // whichever one the solver retained first (#2734). Asking for
        // derivation zero when none was retained is what reports whether
        // retention was disabled or the quality was dropped, so an empty
        // retention still runs exactly one pass.
        let derivations = reached.retained_derivations(quality).max(1);
        for derivation in 0..derivations {
            let Some(bounded_limits) = budget.attribution_limits(&candidate, witness_limits) else {
                origin_truncated = true;
                witness_truncated = true;
                witness_truncation_cause = witness_truncation_cause
                    .or(Some(TaintWitnessTruncationCause::CollectionBudget));
                budget.truncated = true;
                budget.attribution.note_run_exhausted_at_limit();
                break;
            };
            let reconstructed = result.fact_result().witness_for_reached_derivation(
                reached,
                quality,
                derivation,
                bounded_limits,
            );
            budget.charge_attribution(&mut candidate, &reconstructed, bounded_limits);
            match reconstructed {
                Ok(witness) => {
                    let witness = witness.with_observation_quality(if meeting.is_uncertain() {
                        crate::dataflow::PathQuality::UNPROVEN_PARTIAL
                    } else {
                        crate::dataflow::PathQuality::PROVEN_COMPLETE
                    });
                    let witness = Arc::new(witness);
                    // Sibling derivations the retention limit dropped are still not
                    // marked truncated: this witness's own steps are complete
                    // without them, and the production retention limit of one
                    // alternative per quality would otherwise mark nearly every
                    // witness.
                    witness_truncated |= witness.truncated();
                    witness_truncation_cause = witness_truncation_cause.or(witness
                        .truncation_cause()
                        .map(TaintWitnessTruncationCause::Reconstruction));
                    budget.truncated |= witness.truncated();
                    collect_step_origins(
                        plan,
                        result,
                        &problem,
                        classes,
                        limit,
                        reached.entry().call_context(),
                        witness.steps(),
                        &witness,
                        &mut origins,
                        &mut evidence,
                        &mut origin_truncated,
                    )?;
                    if !budget.retain_witness(
                        &witness,
                        witness.work().emitted_steps(),
                        witness.work().evidence_expansions(),
                    ) {
                        for (_, _, _, witnesses) in &mut evidence {
                            witnesses.retain(|retained| !Arc::ptr_eq(retained, &witness));
                        }
                        witness_truncated = true;
                        witness_truncation_cause = witness_truncation_cause
                            .or(Some(TaintWitnessTruncationCause::CollectionBudget));
                    }
                    // A path edge is relative to its entry, so a witness whose entry
                    // fact is not the distinguished zero fact begins mid-flow: the
                    // value was already tainted when the procedure was entered, and
                    // the step that generated it belongs to a caller (#2546).
                    if !entry_fact_is_zero(result, reached.entry())? {
                        pending_callers
                            .push(PendingCallerContext::new(reached.entry().clone(), &witness));
                    }
                }
                Err(SummaryWitnessError::RetentionDisabled) => witness_unavailable = true,
                Err(SummaryWitnessError::QualityNotRetained(_)) => {
                    witness_truncated = true;
                    witness_truncation_cause = witness_truncation_cause
                        .or(Some(TaintWitnessTruncationCause::QualityNotRetained));
                }
                Err(error) => return Err(TaintFindingError::Witness(error)),
            }
        }
    }
    // Walk back through the published incoming-call relations until the chain
    // reaches an entry the solve itself seeded. Each replayed call witness ends
    // at exactly the entry seed its suffix begins with, so concatenating them
    // yields one realizable caller-to-sink path -- real evidence, never an
    // origin inferred from the callee's own text or naming.
    let mut caller_expansions = 0usize;
    'callers: while let Some(context) = pending_callers.pop() {
        for incoming in result.fact_result().incoming_calls_for(&context.entry) {
            // A recursive chain would replay an entry the suffix already
            // crossed. A longer replay of the same cycle reaches the same
            // callers and can add no origin the first pass did not.
            if context.chain.contains(incoming.caller()) {
                continue;
            }
            for quality in incoming.path_qualities().iter() {
                // The same union-over-derivations rule as the reached walk
                // above: one call can be reached along several caller-relative
                // paths, each of which can carry its own sources (#2734).
                for derivation in 0..incoming.retained_derivations(quality).max(1) {
                    if caller_expansions == MAX_ORIGIN_CALLER_EXPANSIONS {
                        origin_truncated = true;
                        break 'callers;
                    }
                    let Some(bounded_limits) =
                        budget.attribution_limits(&candidate, witness_limits)
                    else {
                        origin_truncated = true;
                        witness_truncated = true;
                        witness_truncation_cause = witness_truncation_cause
                            .or(Some(TaintWitnessTruncationCause::CollectionBudget));
                        budget.truncated = true;
                        budget.attribution.note_run_exhausted_at_limit();
                        break 'callers;
                    };
                    let reconstructed = result.fact_result().witness_for_incoming_call_derivation(
                        incoming,
                        quality,
                        derivation,
                        bounded_limits,
                    );
                    budget.charge_attribution(&mut candidate, &reconstructed, bounded_limits);
                    let call_witness = match reconstructed {
                        Ok(call_witness) => call_witness,
                        Err(SummaryWitnessError::RetentionDisabled) => {
                            witness_unavailable = true;
                            continue;
                        }
                        Err(SummaryWitnessError::QualityNotRetained(_)) => {
                            witness_truncated = true;
                            witness_truncation_cause = witness_truncation_cause
                                .or(Some(TaintWitnessTruncationCause::QualityNotRetained));
                            continue;
                        }
                        Err(error) => return Err(TaintFindingError::Witness(error)),
                    };
                    caller_expansions = caller_expansions.saturating_add(1);
                    let retained_steps = call_witness.work().emitted_steps();
                    let retained_expansions = call_witness.work().evidence_expansions();
                    let call_steps = call_witness.steps().len();
                    let Some(composed) =
                        call_witness.joined_at_call(&context.witness, witness_limits.max_steps())
                    else {
                        // A retention marker carries no steps, so there is nothing
                        // to compose and nothing the caller could witness.
                        witness_truncated = true;
                        witness_truncation_cause = witness_truncation_cause
                            .or(Some(TaintWitnessTruncationCause::CollectionBudget));
                        continue;
                    };
                    witness_truncated |= composed.truncated();
                    witness_truncation_cause = witness_truncation_cause.or(composed
                        .truncation_cause()
                        .map(TaintWitnessTruncationCause::Reconstruction));
                    budget.truncated |= composed.truncated();
                    let composed = Arc::new(composed);
                    // Only the replayed call's own steps are scanned: the suffix's
                    // generating steps were already attributed to the witness that
                    // contains them.
                    collect_step_origins(
                        plan,
                        result,
                        &problem,
                        classes,
                        limit,
                        incoming.caller().call_context(),
                        &composed.steps()[..call_steps.min(composed.steps().len())],
                        &composed,
                        &mut origins,
                        &mut evidence,
                        &mut origin_truncated,
                    )?;
                    if !budget.retain_witness(&composed, retained_steps, retained_expansions) {
                        for (_, _, _, witnesses) in &mut evidence {
                            witnesses.retain(|retained| !Arc::ptr_eq(retained, &composed));
                        }
                        witness_truncated = true;
                        witness_truncation_cause = witness_truncation_cause
                            .or(Some(TaintWitnessTruncationCause::CollectionBudget));
                    }
                    if !entry_fact_is_zero(result, incoming.caller())? {
                        pending_callers.push(PendingCallerContext::extended(
                            &context,
                            incoming.caller().clone(),
                            &composed,
                        ));
                    }
                }
            }
        }
    }
    if witness_truncated
        && (candidate.steps == witness_limits.max_steps()
            || candidate.expansions == witness_limits.max_expansions())
    {
        budget.attribution.record_candidate_exhaustion();
    }
    evidence.sort_by(|left, right| left.0.cmp(&right.0));
    let evidence = evidence
        .into_iter()
        .map(|(origin, classes, reached_classes, witnesses)| {
            let mut closures = Vec::new();
            let source = plan
                .sources()
                .iter()
                .find(|source| source.origin() == &origin)
                .and_then(|source| plan.value_flow().source(source.source()))
                .expect("reconstructed origin names a live source");
            // Native or authored closure validation cannot discharge an
            // uncertain source/meeting. Keep its dependencies independently.
            let mut certain_path = !meeting.is_uncertain() && !witnesses.is_empty();
            for witness in &witnesses {
                for closure in plan
                    .value_flow()
                    .witness_arm_closures(witness, source.point())
                {
                    if !closures.contains(&closure) {
                        closures.push(closure);
                    }
                }
                if let Some(certain) = plan.value_flow().certain_witness_closures(
                    result.fact_result(),
                    witness,
                    source,
                    sink,
                ) {
                    for closure in certain {
                        if !closures.contains(&closure) {
                            closures.push(closure);
                        }
                    }
                } else {
                    certain_path = false;
                }
            }
            let closure_bytes = size_of_val(closures.as_slice()).saturating_add(
                closures
                    .iter()
                    .map(AuthoredArmClosure::retained_heap_bytes)
                    .fold(0usize, usize::saturating_add),
            );
            if closure_bytes
                > budget
                    .limits
                    .max_retained_witness_bytes
                    .saturating_sub(budget.retained_witness_bytes)
            {
                closures.clear();
                certain_path = false;
                witness_truncated = true;
                witness_truncation_cause = witness_truncation_cause
                    .or(Some(TaintWitnessTruncationCause::CollectionBudget));
                budget.truncated = true;
            } else {
                budget.retained_witness_bytes =
                    budget.retained_witness_bytes.saturating_add(closure_bytes);
            }
            TaintOriginFindingEvidence::from_parts(
                origin,
                classes,
                reached_classes,
                witnesses.into_boxed_slice(),
                certain_path,
                closures.into_boxed_slice(),
                None,
            )
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    Ok(TaintOriginStatus::from_parts(
        origins.into_iter().collect::<Vec<_>>().into_boxed_slice(),
        evidence,
        origin_truncated,
        witness_truncated,
        witness_truncation_cause,
        witness_unavailable,
    ))
}

fn point_locator(
    point: &brokk_bifrost_analysis::analyzer::semantic::ProgramPointHandle,
) -> Result<SemanticLocator, TaintFindingError> {
    let _row = point
        .procedure()
        .semantics()
        .point(point.id())
        .ok_or(TaintFindingError::InvalidResult)?;
    point
        .locator()
        .cloned()
        .ok_or(TaintFindingError::InvalidResult)
}
