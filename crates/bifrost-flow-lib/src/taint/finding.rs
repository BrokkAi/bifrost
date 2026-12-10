use std::{mem::size_of_val, sync::Arc};

use crate::dataflow::{PathQualityFrontier, SummaryWitness};
use crate::value_flow::{
    AuthoredArmClosure, ValueFlowCarrier, ValueFlowCarrierKey, ValueFlowEventKey,
    ValueFlowObservationPhase, ValueFlowSinkId, semantic_locator_heap_bytes,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    ProcedureHandle, ProgramPointHandle, SemanticArtifactKey, SemanticLocator,
};

use brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap;

use super::{
    SourceEventKey, TaintAnalysisPlan, TaintClassSet, TaintSummaryResult, TaintUniverseHash,
};

pub use brokk_bifrost_flow_api::taint::finding::{
    TaintAttributionBudget, TaintAttributionWork, TaintFindingCollectionLimits, TaintFindingError,
    TaintWitnessTruncationCause,
};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintFindingKey {
    universe: TaintUniverseHash,
    snapshot: SemanticArtifactKey,
    sink: ValueFlowEventKey,
    entry: SemanticLocator,
    entry_carrier: Option<ValueFlowCarrierKey>,
    entry_uncertain: bool,
    meeting_site: SemanticLocator,
    meeting_uncertain: bool,
}

impl TaintFindingKey {
    pub const fn universe(&self) -> TaintUniverseHash {
        self.universe
    }

    pub const fn sink(&self) -> &ValueFlowEventKey {
        &self.sink
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintOriginStatus {
    origins: Box<[SourceEventKey]>,
    evidence: Box<[TaintOriginFindingEvidence]>,
    origin_truncated: bool,
    witness_truncated: bool,
    witness_truncation_cause: Option<TaintWitnessTruncationCause>,
    witness_unavailable: bool,
}

/// Exact retained evidence for one source occurrence contributing to a finding.
///
/// The class set is computed at the source step by the taint problem rather
/// than reconstructed later from policy labels. Witnesses are the bounded
/// values already reconstructed while collecting the finding; consumers must
/// not invoke the solver again to project them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintOriginFindingEvidence {
    origin: SourceEventKey,
    /// Source-declared classes that contributed along this witness.
    classes: TaintClassSet,
    /// Classes observed at the sink after every intervening transform.
    reached_classes: TaintClassSet,
    witnesses: Box<[Arc<SummaryWitness>]>,
    certain_path: bool,
    authored_arm_closures: Box<[AuthoredArmClosure]>,
    /// The phase and carrier of a source that a composition matched on its
    /// frontier, which the plan does not hold. `None` for a source of the
    /// plan, whose specification the plan answers.
    frontier_source: Option<(ValueFlowObservationPhase, ValueFlowCarrier)>,
}

impl TaintOriginFindingEvidence {
    /// The phase and carrier of a source matched on a composition's frontier;
    /// `None` when the plan holds the source's specification.
    pub fn frontier_source(&self) -> Option<(ValueFlowObservationPhase, &ValueFlowCarrier)> {
        self.frontier_source
            .as_ref()
            .map(|(phase, carrier)| (*phase, carrier))
    }

    pub const fn origin(&self) -> &SourceEventKey {
        &self.origin
    }

    pub const fn classes(&self) -> &TaintClassSet {
        &self.classes
    }

    pub const fn reached_classes(&self) -> &TaintClassSet {
        &self.reached_classes
    }

    pub const fn witnesses(&self) -> &[Arc<SummaryWitness>] {
        &self.witnesses
    }

    /// A concrete retained path that is proven and complete at every hop,
    /// counting a complete, exactly bound authored summary from an active
    /// pack as closing its call (#5218). The authored dependencies it rests
    /// on are in `authored_arm_closures`.
    pub const fn has_certain_path(&self) -> bool {
        self.certain_path
    }

    /// Authored dependencies associated with this source occurrence's paths.
    pub fn authored_arm_closures(&self) -> &[AuthoredArmClosure] {
        &self.authored_arm_closures
    }
}

/// Stable semantic entry attached to one finding.
///
/// This retains the sink-owning procedure and its live entry fact rather than
/// a query-local `FactId`, so cached transitive observations and uncached
/// callee observations compare identically after actual-to-formal remapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintFindingEntry {
    procedure: ProcedureHandle,
    point: ProgramPointHandle,
    fact: super::TaintFact,
}

impl TaintFindingEntry {
    pub const fn procedure(&self) -> &ProcedureHandle {
        &self.procedure
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn fact(&self) -> super::TaintFact {
        self.fact
    }
}

impl TaintOriginStatus {
    /// Fold paths from distinct composed sources that resolve to one durable
    /// origin, as happens when several sources cross the same store read.
    #[doc(hidden)]
    pub fn composed_merged(
        mut evidence: Vec<TaintOriginFindingEvidence>,
        witness_unavailable: bool,
    ) -> Result<Self, TaintFindingError> {
        evidence.sort_by(|left, right| left.origin.cmp(&right.origin));
        let mut origins: Vec<TaintOriginFindingEvidence> = Vec::new();
        for origin in evidence {
            if let Some(existing) = origins.last_mut()
                && existing.origin == origin.origin
            {
                if existing.frontier_source != origin.frontier_source {
                    return Err(TaintFindingError::InvalidResult);
                }
                existing.classes = existing.classes.union(&origin.classes);
                existing.reached_classes = existing.reached_classes.union(&origin.reached_classes);
                existing.certain_path |= origin.certain_path;
                let mut witnesses = Vec::from(std::mem::take(&mut existing.witnesses));
                for witness in origin.witnesses {
                    if !witnesses.contains(&witness) {
                        witnesses.push(witness);
                    }
                }
                existing.witnesses = witnesses.into_boxed_slice();
                let mut closures = Vec::from(std::mem::take(&mut existing.authored_arm_closures));
                for closure in origin.authored_arm_closures {
                    if !closures.contains(&closure) {
                        closures.push(closure);
                    }
                }
                existing.authored_arm_closures = closures.into_boxed_slice();
            } else {
                origins.push(origin);
            }
        }
        Ok(Self::composed(origins, witness_unavailable))
    }

    pub const fn origins(&self) -> &[SourceEventKey] {
        &self.origins
    }

    pub const fn evidence(&self) -> &[TaintOriginFindingEvidence] {
        &self.evidence
    }

    pub const fn origin_truncated(&self) -> bool {
        self.origin_truncated
    }

    pub const fn witness_truncated(&self) -> bool {
        self.witness_truncated
    }

    /// The exact first cause that made retained witness evidence incomplete.
    pub const fn witness_truncation_cause(&self) -> Option<TaintWitnessTruncationCause> {
        self.witness_truncation_cause
    }

    pub const fn witness_unavailable(&self) -> bool {
        self.witness_unavailable
    }

    pub const fn is_complete(&self) -> bool {
        !self.origin_truncated && !self.witness_truncated && !self.witness_unavailable
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintFinding {
    model_receipt: brokk_bifrost_flow_api::model_attribution::ModelReceipt,
    key: TaintFindingKey,
    sink: ValueFlowSinkId,
    classes: TaintClassSet,
    entry: TaintFindingEntry,
    path_qualities: PathQualityFrontier,
    proven: bool,
    complete: bool,
    origins: TaintOriginStatus,
}

impl TaintFinding {
    #[doc(hidden)]
    pub fn retained_inputs_heap(&self, heap: &mut RetainedHeap) {
        use brokk_bifrost_analysis::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        self.classes.retained_heap(heap);
        heap.add(
            brokk_bifrost_flow_api::model_attribution::model_receipt_heap_bytes(
                &self.model_receipt,
            ),
        );
        heap.owned_slice(self.origins.origins.as_ref());
        heap.owned_slice(self.origins.evidence.as_ref());
        for evidence in &self.origins.evidence {
            evidence.classes.retained_heap(heap);
            evidence.reached_classes.retained_heap(heap);
            heap.owned_slice(evidence.witnesses.as_ref());
            heap.owned_slice(evidence.authored_arm_closures.as_ref());
            for closure in &evidence.authored_arm_closures {
                heap.add(closure.origin().model().as_str().len());
            }
            for witness in &evidence.witnesses {
                heap.arc(witness, |witness, heap| {
                    heap.add(
                        witness
                            .retained_bytes()
                            .saturating_sub(std::mem::size_of::<SummaryWitness>()),
                    );
                });
            }
        }
        let mut census = RetainedArtifactWalker::new(heap);
        census.artifact_key(&self.key.snapshot);
        census.procedure(self.entry.procedure());
        census.procedure(self.entry.point().procedure());
        census.locator(self.key.sink.site());
        census.locator(&self.key.entry);
        census.locator(&self.key.meeting_site);
        if let Some(carrier) = &self.key.entry_carrier {
            carrier.retained_allocations(&mut census);
        }
        for origin in &self.origins.origins {
            census.locator(origin.value_flow_key().site());
        }
        for evidence in &self.origins.evidence {
            census.locator(evidence.origin.value_flow_key().site());
            if let Some((_, carrier)) = &evidence.frontier_source {
                carrier.retained_artifacts(&mut census);
            }
            for closure in &evidence.authored_arm_closures {
                census.locator(closure.target());
                census.context(closure.call_context());
                census.procedure(closure.call().procedure());
            }
            for witness in &evidence.witnesses {
                for step in witness.steps() {
                    census.procedure(step.source().procedure());
                    if let Some(target) = step.target() {
                        census.procedure(target.procedure());
                    }
                    if let Some(origin) = step.origin() {
                        census.procedure(origin.procedure());
                    }
                }
            }
        }
        census.finish();
    }

    #[doc(hidden)]
    pub fn retained_heap(&self, heap: &mut RetainedHeap) {
        let witness_bytes = self
            .origins
            .evidence
            .iter()
            .flat_map(|e| e.witnesses.iter())
            .map(|w| w.retained_bytes())
            .sum::<usize>();
        heap.add(self.owned_heap_bytes().saturating_sub(witness_bytes));
        for witness in self
            .origins
            .evidence
            .iter()
            .flat_map(|e| e.witnesses.iter())
        {
            heap.arc(witness, |witness, heap| {
                heap.add(
                    witness
                        .retained_bytes()
                        .saturating_sub(std::mem::size_of::<SummaryWitness>()),
                )
            });
        }
    }

    #[doc(hidden)]
    pub fn owned_heap_bytes(&self) -> usize {
        let finding = self;

        finding
            .key
            .sink
            .retained_bytes()
            .saturating_add(semantic_locator_heap_bytes(&finding.key.entry))
            .saturating_add(
                finding
                    .key
                    .entry_carrier
                    .as_ref()
                    .map_or(0, ValueFlowCarrierKey::retained_bytes),
            )
            .saturating_add(semantic_locator_heap_bytes(&finding.key.meeting_site))
            .saturating_add(finding.classes.retained_heap_bytes())
            .saturating_add(
                brokk_bifrost_flow_api::model_attribution::model_receipt_heap_bytes(
                    &finding.model_receipt,
                ),
            )
            .saturating_add(size_of_val(&*finding.origins.origins))
            .saturating_add(size_of_val(&*finding.origins.evidence))
            .saturating_add(
                finding
                    .origins
                    .origins
                    .iter()
                    .map(|origin| origin.value_flow_key().retained_bytes())
                    .fold(0usize, usize::saturating_add),
            )
            .saturating_add(
                finding
                    .origins
                    .evidence
                    .iter()
                    .map(|evidence| {
                        evidence
                            .origin
                            .value_flow_key()
                            .retained_bytes()
                            .saturating_add(evidence.classes.retained_heap_bytes())
                            .saturating_add(evidence.reached_classes.retained_heap_bytes())
                            .saturating_add(size_of_val(&*evidence.authored_arm_closures))
                            .saturating_add(
                                evidence
                                    .authored_arm_closures
                                    .iter()
                                    .map(AuthoredArmClosure::retained_heap_bytes)
                                    .fold(0usize, usize::saturating_add),
                            )
                            .saturating_add(size_of_val(&*evidence.witnesses))
                            .saturating_add(
                                evidence
                                    .witnesses
                                    .iter()
                                    .map(|witness| witness.retained_bytes())
                                    .fold(0usize, usize::saturating_add),
                            )
                    })
                    .fold(0usize, usize::saturating_add),
            )
    }

    pub fn model_receipt(&self) -> &brokk_bifrost_flow_api::model_attribution::ModelReceipt {
        &self.model_receipt
    }

    pub fn merge_model_receipt(
        &mut self,
        receipt: &brokk_bifrost_flow_api::model_attribution::ModelReceipt,
    ) {
        self.model_receipt = brokk_bifrost_flow_api::model_attribution::model_receipt_merge(
            &self.model_receipt,
            receipt,
            brokk_bifrost_flow_api::model_attribution::SUMMARY_RECEIPT_CAP,
        );
    }

    /// Preserve the captured meeting's uncertainty separately from its siblings.
    #[doc(hidden)]
    pub fn with_meeting_fact(mut self, fact: super::TaintFact) -> Self {
        assert_eq!(
            fact.sink(),
            Some(self.sink),
            "a finding retains its own meeting"
        );
        self.key.meeting_uncertain = fact.is_uncertain();
        self
    }

    pub const fn key(&self) -> &TaintFindingKey {
        &self.key
    }

    pub const fn sink(&self) -> ValueFlowSinkId {
        self.sink
    }

    pub const fn classes(&self) -> &TaintClassSet {
        &self.classes
    }

    pub const fn entry(&self) -> &TaintFindingEntry {
        &self.entry
    }

    pub const fn path_qualities(&self) -> PathQualityFrontier {
        self.path_qualities
    }

    pub const fn is_proven(&self) -> bool {
        self.proven
    }

    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    pub const fn origins(&self) -> &TaintOriginStatus {
        &self.origins
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintFindingReport {
    result: TaintSummaryResult,
    findings: Box<[TaintFinding]>,
    collection_truncated: bool,
    omitted_findings_lower_bound: usize,
    retained_witnesses: usize,
    retained_witness_steps: usize,
    witness_expansions: usize,
    retained_witness_bytes: usize,
    attribution: TaintAttributionWork,
}

impl TaintFindingReport {
    /// One reported site from a composed batch, for the stable Output product.
    /// Per-site execution uses the selected-sink search; this extraction lets
    /// the existing batch route use the same row projector during migration.
    #[doc(hidden)]
    pub fn composed_site(&self, site: &SemanticLocator) -> Self {
        let findings = self
            .findings
            .iter()
            .filter(|finding| finding.key.sink.site() == site)
            .cloned()
            .collect();
        let mut site_report = Self::composed(self.result.clone(), findings);
        site_report.collection_truncated = self.collection_truncated;
        site_report.omitted_findings_lower_bound = self.omitted_findings_lower_bound;
        site_report.attribution = self.attribution;
        site_report
    }

    /// Release what projection no longer needs once the findings, with their
    /// reconstructed witnesses, are final. Retained readers (policy and
    /// CodeQuery projection, candidate certification, per-root completion)
    /// read the findings, facts, coverage and termination; the solved rows,
    /// IDE values and proof graph would otherwise stay live for every batch
    /// until the request's outcome is dropped.
    pub fn into_projected(mut self) -> Self {
        self.result = self.result.into_verdict();
        self
    }

    #[doc(hidden)]
    pub fn take_findings(&mut self) -> Box<[TaintFinding]> {
        std::mem::take(&mut self.findings)
    }

    #[doc(hidden)]
    pub fn with_open_source_coverage(mut self) -> Self {
        self.collection_truncated = true;
        self
    }

    #[doc(hidden)]
    pub fn add_attribution_work(&mut self, work: TaintAttributionWork) {
        self.attribution.attempts += work.attempts;
        self.attribution.steps += work.steps;
        self.attribution.expansions += work.expansions;
        self.attribution.candidate_exhaustions += work.candidate_exhaustions;
        self.attribution.run_exhausted |= work.run_exhausted;
    }

    pub const fn result(&self) -> &TaintSummaryResult {
        &self.result
    }

    pub fn findings(&self) -> &[TaintFinding] {
        &self.findings
    }

    pub fn is_complete(&self) -> bool {
        self.result.is_complete() && !self.collection_truncated
    }

    /// Whether the run concludes precisely only because authored-complete
    /// external procedure summaries closed every open boundary (#1916). A
    /// truncated collection is a real gap, so it never earns this state.
    pub fn is_proven_by_authored_summaries(&self) -> bool {
        self.result.is_proven_by_authored_summaries() && !self.collection_truncated
    }

    /// Authored identities that closed a residual dispatch arm when this
    /// report is proven by summary (#2342). Empty otherwise.
    pub fn authored_arm_closures(&self) -> &[AuthoredArmClosure] {
        if self.collection_truncated {
            return &[];
        }
        self.result.authored_arm_closures()
    }

    pub const fn omitted_findings_lower_bound(&self) -> usize {
        self.omitted_findings_lower_bound
    }

    pub const fn attribution_work(&self) -> TaintAttributionWork {
        self.attribution
    }

    pub const fn retained_witnesses(&self) -> usize {
        self.retained_witnesses
    }

    pub const fn retained_witness_steps(&self) -> usize {
        self.retained_witness_steps
    }

    pub const fn witness_expansions(&self) -> usize {
        self.witness_expansions
    }

    pub const fn retained_witness_bytes(&self) -> usize {
        self.retained_witness_bytes
    }

    #[doc(hidden)]
    pub fn belongs_to(&self, plan: &TaintAnalysisPlan) -> bool {
        Arc::ptr_eq(plan.owner(), self.result.owner())
    }

    /// Full input-product children, including semantic owners. The caller pays
    /// the enclosing report's inline/Arc storage and pins it until census drop.
    #[doc(hidden)]
    pub fn retained_inputs_heap(&self, heap: &mut RetainedHeap) {
        heap.add(
            self.result
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<TaintSummaryResult>())
                .saturating_sub(self.result.fact_result().fact_storage_retained_bytes()),
        );
        heap.arc(self.result.owner(), |_, _| {});
        self.result.fact_result().retained_facts_heap(heap);
        heap.owned_slice(self.findings.as_ref());
        for finding in &self.findings {
            finding.retained_inputs_heap(heap);
        }
        use brokk_bifrost_analysis::analyzer::semantic::service::{
            ArtifactRetentionVisitor, RetainedArtifactWalker,
        };
        let mut census = RetainedArtifactWalker::new(heap);
        for closure in self.result.authored_arm_closures() {
            census.procedure(closure.call().procedure());
            for call in closure.call_context().calls() {
                census.procedure(call.procedure());
            }
        }
        census.finish();
    }

    #[doc(hidden)]
    pub fn retained_heap(&self, heap: &mut RetainedHeap) {
        heap.add(
            self.result
                .retained_bytes()
                .saturating_sub(std::mem::size_of::<TaintSummaryResult>())
                .saturating_sub(self.result.fact_result().fact_storage_retained_bytes()),
        );
        self.result.fact_result().retained_facts_heap(heap);
        heap.slice(&self.findings);
        for finding in &self.findings {
            finding.retained_heap(heap);
        }
    }

    #[doc(hidden)]
    pub fn retained_bytes(&self) -> usize {
        let mut heap = RetainedHeap::default();
        heap.add(std::mem::size_of::<Self>());
        self.retained_heap(&mut heap);
        heap.total()
    }
}

impl TaintOriginFindingEvidence {
    #[doc(hidden)]
    pub fn composed(
        origin: SourceEventKey,
        classes: TaintClassSet,
        reached_classes: TaintClassSet,
        witnesses: Vec<Arc<SummaryWitness>>,
        certain_path: bool,
        authored_arm_closures: Vec<AuthoredArmClosure>,
        frontier_source: Option<(ValueFlowObservationPhase, ValueFlowCarrier)>,
    ) -> Self {
        Self {
            origin,
            classes,
            reached_classes,
            witnesses: witnesses.into_boxed_slice(),
            certain_path,
            authored_arm_closures: authored_arm_closures.into_boxed_slice(),
            frontier_source,
        }
    }
}

impl TaintOriginStatus {
    /// `evidence` holds one entry per distinct origin, sorted by origin.
    #[doc(hidden)]
    pub fn composed(evidence: Vec<TaintOriginFindingEvidence>, witness_unavailable: bool) -> Self {
        assert!(
            evidence
                .windows(2)
                .all(|pair| pair[0].origin < pair[1].origin),
            "composed origin evidence is sorted and distinct"
        );
        Self {
            origins: evidence
                .iter()
                .map(|evidence| evidence.origin.clone())
                .collect(),
            evidence: evidence.into_boxed_slice(),
            origin_truncated: false,
            witness_truncated: false,
            witness_truncation_cause: None,
            witness_unavailable,
        }
    }
}

impl TaintFinding {
    /// A finding at `sink` whose entry is the zero fact at the entry of the
    /// sink's procedure.
    #[doc(hidden)]
    pub fn composed(
        plan: &TaintAnalysisPlan,
        sink: ValueFlowSinkId,
        classes: TaintClassSet,
        path_qualities: PathQualityFrontier,
        proven: bool,
        complete: bool,
        origins: TaintOriginStatus,
    ) -> Result<Self, TaintFindingError> {
        let sink_spec = plan
            .value_flow()
            .sink(sink)
            .ok_or(TaintFindingError::InvalidResult)?;
        let procedure = sink_spec.point().procedure().clone();
        let point = procedure
            .point_handle(procedure.semantics().entry_point())
            .ok_or(TaintFindingError::InvalidResult)?;
        let fact = super::TaintFact::zero();
        let key = TaintFindingKey {
            universe: plan.universe().hash(),
            snapshot: plan.value_flow().root().artifact().key().clone(),
            sink: sink_spec.key().clone(),
            entry: point_locator(&point)?,
            entry_carrier: None,
            entry_uncertain: false,
            meeting_site: sink_spec.key().site().clone(),
            meeting_uncertain: !path_qualities.has_proven_complete_path(),
        };
        Ok(Self {
            model_receipt: Default::default(),
            key,
            sink,
            classes,
            entry: TaintFindingEntry {
                procedure,
                point,
                fact,
            },
            path_qualities,
            proven,
            complete,
            origins,
        })
    }
}

impl TaintFindingReport {
    /// Combine independently composed complete output sites before policy
    /// projection. A repeated event is one public finding with all origins.
    pub fn merge_complete_composed(
        plan: &TaintAnalysisPlan,
        reports: impl IntoIterator<Item = Self>,
    ) -> Result<Self, TaintFindingError> {
        let mut findings = Vec::new();
        let mut attribution = TaintAttributionWork::default();
        let mut derived_complete = true;
        let mut authored = Vec::new();
        for report in reports {
            if !report.belongs_to(plan)
                || !(report.is_complete() || report.is_proven_by_authored_summaries())
                || report
                    .findings
                    .iter()
                    .any(|finding| !finding.complete || !finding.origins.is_complete())
            {
                return Err(TaintFindingError::InvalidResult);
            }
            if report.is_proven_by_authored_summaries() {
                derived_complete = false;
                for closure in report.authored_arm_closures() {
                    if !authored.contains(closure) {
                        authored.push(closure.clone());
                    }
                }
            }
            attribution.attempts = attribution
                .attempts
                .saturating_add(report.attribution.attempts);
            attribution.steps = attribution.steps.saturating_add(report.attribution.steps);
            attribution.expansions = attribution
                .expansions
                .saturating_add(report.attribution.expansions);
            attribution.candidate_exhaustions = attribution
                .candidate_exhaustions
                .saturating_add(report.attribution.candidate_exhaustions);
            attribution.run_exhausted |= report.attribution.run_exhausted;
            findings.extend(report.findings);
        }
        findings.sort_by(|left, right| left.key.cmp(&right.key));
        let mut merged: Vec<TaintFinding> = Vec::with_capacity(findings.len());
        for finding in findings {
            if let Some(previous) = merged.last_mut()
                && previous.key == finding.key
            {
                if previous.sink != finding.sink || previous.entry != finding.entry {
                    return Err(TaintFindingError::InvalidResult);
                }
                previous.merge_model_receipt(&finding.model_receipt);
                previous.classes = previous.classes.union(&finding.classes);
                for quality in finding.path_qualities.iter() {
                    previous.path_qualities.insert(quality);
                }
                previous.proven |= finding.proven;
                previous.complete &= finding.complete;
                previous.origins.witness_unavailable |= finding.origins.witness_unavailable;
                let mut evidence = Vec::from(std::mem::take(&mut previous.origins.evidence));
                evidence.extend(finding.origins.evidence);
                previous.origins = TaintOriginStatus::composed_merged(
                    evidence,
                    previous.origins.witness_unavailable,
                )?;
            } else {
                merged.push(finding);
            }
        }
        let result = TaintSummaryResult::composed(
            plan,
            vec![super::TaintFact::zero()],
            crate::dataflow::SolverTermination::FixedPoint,
            derived_complete,
            (!derived_complete).then_some(authored),
        );
        let mut report = Self::composed(result, merged);
        report.attribution = attribution;
        Ok(report)
    }

    /// Per-pair envelopes retain the first collection's incompleteness without
    /// copying its complete IDE graph for every source/sink pair.
    #[doc(hidden)]
    pub fn refined_pair(
        &self,
        result: TaintSummaryResult,
        findings: Vec<TaintFinding>,
        incomplete: bool,
    ) -> Self {
        let mut report = Self::composed(result, findings);
        report.collection_truncated = self.collection_truncated || incomplete;
        report.omitted_findings_lower_bound = self.omitted_findings_lower_bound;
        report.attribution = self.attribution;
        report
    }

    /// Move the first solve's coverage into the final report. Its original
    /// unfiltered values cannot be used to reconstruct removed origins.
    #[doc(hidden)]
    pub fn into_refined_findings(self, findings: Vec<TaintFinding>, incomplete: bool) -> Self {
        let mut report = Self::composed(self.result.without_observed_values(), findings);
        report.collection_truncated = self.collection_truncated || incomplete;
        report.omitted_findings_lower_bound = self.omitted_findings_lower_bound;
        report.attribution = self.attribution;
        report
    }

    #[doc(hidden)]
    pub fn composed(result: TaintSummaryResult, mut findings: Vec<TaintFinding>) -> Self {
        findings.sort_by(|left, right| left.key.cmp(&right.key));
        let (retained_witnesses, retained_witness_steps, retained_witness_bytes) = findings
            .iter()
            .flat_map(|finding| finding.origins.evidence.iter())
            .flat_map(|evidence| evidence.witnesses.iter())
            .fold(
                (0usize, 0usize, 0usize),
                |(count, steps, bytes), witness| {
                    (
                        count + 1,
                        steps.saturating_add(witness.steps().len()),
                        bytes.saturating_add(witness.retained_bytes()),
                    )
                },
            );
        Self {
            result,
            collection_truncated: false,
            omitted_findings_lower_bound: 0,
            retained_witnesses,
            retained_witness_steps,
            witness_expansions: 0,
            attribution: TaintAttributionWork::default(),
            retained_witness_bytes,
            findings: findings.into_boxed_slice(),
        }
    }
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

impl TaintFindingKey {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        universe: TaintUniverseHash,
        snapshot: SemanticArtifactKey,
        sink: ValueFlowEventKey,
        entry: SemanticLocator,
        entry_carrier: Option<ValueFlowCarrierKey>,
        entry_uncertain: bool,
        meeting_site: SemanticLocator,
        meeting_uncertain: bool,
    ) -> Self {
        Self {
            universe,
            snapshot,
            sink,
            entry,
            entry_carrier,
            entry_uncertain,
            meeting_site,
            meeting_uncertain,
        }
    }
}

impl TaintOriginStatus {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        origins: Box<[SourceEventKey]>,
        evidence: Box<[TaintOriginFindingEvidence]>,
        origin_truncated: bool,
        witness_truncated: bool,
        witness_truncation_cause: Option<TaintWitnessTruncationCause>,
        witness_unavailable: bool,
    ) -> Self {
        Self {
            origins,
            evidence,
            origin_truncated,
            witness_truncated,
            witness_truncation_cause,
            witness_unavailable,
        }
    }
}

impl TaintOriginFindingEvidence {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        origin: SourceEventKey,
        classes: TaintClassSet,
        reached_classes: TaintClassSet,
        witnesses: Box<[Arc<SummaryWitness>]>,
        certain_path: bool,
        authored_arm_closures: Box<[AuthoredArmClosure]>,
        frontier_source: Option<(ValueFlowObservationPhase, ValueFlowCarrier)>,
    ) -> Self {
        Self {
            origin,
            classes,
            reached_classes,
            witnesses,
            certain_path,
            authored_arm_closures,
            frontier_source,
        }
    }
}

impl TaintFindingEntry {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        procedure: ProcedureHandle,
        point: ProgramPointHandle,
        fact: super::TaintFact,
    ) -> Self {
        Self {
            procedure,
            point,
            fact,
        }
    }
}

impl TaintFinding {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        model_receipt: brokk_bifrost_flow_api::model_attribution::ModelReceipt,
        key: TaintFindingKey,
        sink: ValueFlowSinkId,
        classes: TaintClassSet,
        entry: TaintFindingEntry,
        path_qualities: PathQualityFrontier,
        proven: bool,
        complete: bool,
        origins: TaintOriginStatus,
    ) -> Self {
        Self {
            model_receipt,
            key,
            sink,
            classes,
            entry,
            path_qualities,
            proven,
            complete,
            origins,
        }
    }
}

impl TaintFindingReport {
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        result: TaintSummaryResult,
        findings: Box<[TaintFinding]>,
        collection_truncated: bool,
        omitted_findings_lower_bound: usize,
        retained_witnesses: usize,
        retained_witness_steps: usize,
        witness_expansions: usize,
        retained_witness_bytes: usize,
        attribution: TaintAttributionWork,
    ) -> Self {
        Self {
            result,
            findings,
            collection_truncated,
            omitted_findings_lower_bound,
            retained_witnesses,
            retained_witness_steps,
            witness_expansions,
            retained_witness_bytes,
            attribution,
        }
    }
}
