//! SQL-readable identities for composed output products.

pub use brokk_bifrost_flow_api::taint::output_product::*;

use serde::{Deserialize, Serialize};

use super::{TaintAnalysisPlan, TaintFindingReport};
use crate::dataflow::{
    PathQualityFrontier, SummaryWitnessStepKind, WitnessStepRow, WitnessStepState,
};
use crate::taint::compose::ValueTypeBarrierCheck;
use crate::value_flow::{AuthoredArmClosure, ValueFlowSinkId};
use brokk_bifrost_analysis::analyzer::semantic::{
    EvidenceCompleteness, ProofStatus, SemanticLocator,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputBarrierPairRow {
    pub lenient: Box<OutputReportRow>,
    pub strict: Option<Box<OutputReportRow>>,
}

/// One anchor's report content before policy projection. Witness paths are
/// shared by index so a store crossing can name the same retained path.
// Version 2 is burned; version 3 requires the typed modeled-receiver operand.
// G10 #9937: V4 retains selected procedure-summary provenance on composed
// witness steps. M2a #9947: V5 fences products without replayable composition
// diagnostics. Close-match 1b: V6 adds finding model receipts. #10399: V7 also
// records the cause of each provider refusal beside its row in the Output
// product, which decides whether an Output carrying it may be published. The
// DTO is compared for equality, so versions 1-7 are rejected; absent selected
// summaries keep an absent provenance field.
// #10687 B: V8 renders finding diagnostics for partial findings in any run state with
// residual causes appended, and the final preparation strip exempts composition payloads.
// #11266: selected endpoint evidence locations are separate from event identity.
// #4967: V10 keeps the full selected-body interpretation in every call row.
// A boolean cannot distinguish an executable body from Base.
// #17330: V11 types sanitizer declines and records region-level unproven declines / kill-selector gaps.
const OUTPUT_REPORT_VERSION: u32 = 11;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputReportRow {
    version: u32,
    pub anchor: OutputLocatorRow,
    pub findings: Vec<OutputFindingRow>,
    pub witnesses: Vec<OutputWitnessRow>,
    pub store_crossings: Vec<OutputStoreCrossingRow>,
    pub store_seed_evidence: Vec<OutputStoreSeedEvidenceRow>,
    pub sanitizer_declines: Vec<OutputSanitizerDeclineRow>,
    pub unproven_guard_declines: Vec<OutputUnprovenGuardDeclineRow>,
    pub unproven_decline_policy_labels: Vec<(String, String)>,
    pub kill_selector_gap_policies: Vec<String>,
    pub barrier_notes: Vec<OutputBarrierNoteRow>,
    pub barrier_pairs: Vec<OutputBarrierPairRow>,
    pub authored_arm_closures: Vec<OutputAuthoredClosureRow>,
    pub fixed_point: bool,
    pub complete: bool,
    pub proven_by_authored_summaries: bool,
    pub omitted_findings_lower_bound: usize,
    pub retained_witnesses: usize,
    pub retained_witness_steps: usize,
    pub witness_expansions: usize,
    pub retained_witness_bytes: usize,
    pub attribution_attempts: usize,
    pub attribution_steps: usize,
    pub attribution_expansions: usize,
    pub attribution_candidate_exhaustions: usize,
    pub attribution_run_exhausted: bool,
}

impl OutputReportRow {
    /// The stored Output format fence. Readers check it before interpreting
    /// any nested procedure coordinate or applying a legacy default.
    pub const fn format_version() -> u32 {
        OUTPUT_REPORT_VERSION
    }

    /// The row of an anchor whose composition was stopped by a budget before it
    /// produced anything: no findings, nothing proven, and incomplete. It is
    /// never stored; the unit that holds it is refused.
    pub fn stopped(anchor: &SemanticLocator) -> Self {
        Self {
            version: OUTPUT_REPORT_VERSION,
            anchor: OutputLocatorRow::encode(anchor),
            findings: Vec::new(),
            witnesses: Vec::new(),
            store_crossings: Vec::new(),
            store_seed_evidence: Vec::new(),
            sanitizer_declines: Vec::new(),
            unproven_guard_declines: Vec::new(),
            unproven_decline_policy_labels: Vec::new(),
            kill_selector_gap_policies: Vec::new(),
            barrier_notes: Vec::new(),
            barrier_pairs: Vec::new(),
            authored_arm_closures: Vec::new(),
            fixed_point: false,
            complete: false,
            proven_by_authored_summaries: false,
            omitted_findings_lower_bound: 0,
            retained_witnesses: 0,
            retained_witness_steps: 0,
            witness_expansions: 0,
            retained_witness_bytes: 0,
            attribution_attempts: 0,
            attribution_steps: 0,
            attribution_expansions: 0,
            attribution_candidate_exhaustions: 0,
            attribution_run_exhausted: false,
        }
    }

    /// Whether a retained finding has this origin event. Store-seed evidence
    /// is kept only for such a read.
    pub fn retains_origin_event(&self, event: &OutputEventRow) -> bool {
        self.findings
            .iter()
            .any(|finding| finding.origins.iter().any(|origin| origin.event == *event))
    }

    /// Whether a retained witness still contains the declined sanitizer step.
    pub fn retains_sanitizer_step(
        &self,
        point: &OutputLocatorRow,
        point_id: usize,
        target_id: Option<usize>,
    ) -> bool {
        self.witnesses
            .iter()
            .flat_map(|witness| &witness.steps)
            .any(|step| {
                step.source == *point
                    && step.source_point == point_id
                    && target_id.is_none_or(|target| step.target_point == Some(target))
            })
    }

    /// Extract one anchor from a freshly composed multi-sink batch and pass
    /// it through the same validated JSON representation as a reused unit.
    pub fn encode_site_from_batch(
        plan: &TaintAnalysisPlan,
        anchor: &SemanticLocator,
        report: &TaintFindingReport,
    ) -> Result<Self, OutputProductError> {
        Self::encode_site_with_composition(plan, anchor, report, &[], &[], &[])
    }

    /// Restrict every evidence channel of a freshly composed batch to one
    /// reported site before it enters the durable row projector.
    pub fn encode_site_with_composition(
        plan: &TaintAnalysisPlan,
        anchor: &SemanticLocator,
        report: &TaintFindingReport,
        crossings: &[crate::taint::compose::ComposedStoreCrossing],
        barrier_notes: &[crate::taint::compose::ValueTypeBarrierFindingNotes],
        barrier_pairs: &[crate::taint::compose::ValueTypeBarrierPairEvidence],
    ) -> Result<Self, OutputProductError> {
        let site_report = report.composed_site(anchor);
        let crossings = crossings
            .iter()
            .filter(|crossing| crossing.sink.site() == anchor)
            .cloned()
            .collect::<Vec<_>>();
        let barrier_notes = barrier_notes
            .iter()
            .filter(|note| note.sink.site() == anchor)
            .cloned()
            .collect::<Vec<_>>();
        let barrier_pairs = barrier_pairs
            .iter()
            .filter(|pair| {
                pair.lenient
                    .findings()
                    .iter()
                    .any(|finding| finding.key().sink().site() == anchor)
            })
            .map(|pair| crate::taint::compose::ValueTypeBarrierPairEvidence {
                lenient: pair.lenient.composed_site(anchor),
                strict: pair
                    .strict
                    .as_ref()
                    .map(|report| report.composed_site(anchor)),
            })
            .collect::<Vec<_>>();
        Self::decode_for_plan(
            plan,
            Self::encode_with_composition(
                plan,
                anchor,
                &site_report,
                &crossings,
                &barrier_notes,
                &barrier_pairs,
            )?,
        )
    }

    pub fn encode(
        plan: &TaintAnalysisPlan,
        anchor: &SemanticLocator,
        report: &TaintFindingReport,
    ) -> Result<serde_json::Value, OutputProductError> {
        Self::encode_with_crossings(plan, anchor, report, &[])
    }

    pub fn encode_with_crossings(
        plan: &TaintAnalysisPlan,
        anchor: &SemanticLocator,
        report: &TaintFindingReport,
        crossings: &[crate::taint::compose::ComposedStoreCrossing],
    ) -> Result<serde_json::Value, OutputProductError> {
        Self::encode_with_composition(plan, anchor, report, crossings, &[], &[])
    }

    pub fn encode_with_composition(
        plan: &TaintAnalysisPlan,
        anchor: &SemanticLocator,
        report: &TaintFindingReport,
        crossings: &[crate::taint::compose::ComposedStoreCrossing],
        barrier_notes: &[crate::taint::compose::ValueTypeBarrierFindingNotes],
        barrier_pairs: &[crate::taint::compose::ValueTypeBarrierPairEvidence],
    ) -> Result<serde_json::Value, OutputProductError> {
        let labels = |classes| {
            plan.universe()
                .stable_classes(classes)
                .map(|classes| {
                    classes
                        .into_iter()
                        .map(|class| class.as_str().to_owned())
                        .collect()
                })
                .map_err(|_| OutputProductError::Corrupt)
        };
        let mut witnesses = Vec::new();
        let mut findings = Vec::new();
        for finding in report.findings() {
            if finding.key().sink().site() != anchor {
                return Err(OutputProductError::Corrupt);
            }
            let mut origins = Vec::new();
            for origin in finding.origins().evidence() {
                let mut witness_paths = Vec::new();
                for witness in origin.witnesses() {
                    let mut steps = Vec::new();
                    for step in witness.steps() {
                        let row = WitnessStepRow::encode(step, |fact| Some(fact.index()))
                            .map_err(|_| OutputProductError::Corrupt)?;
                        steps.push(OutputWitnessStepRow {
                            summary_fingerprint: step.summary().map(|summary| summary.fingerprint().to_string()),
                            kind: match row.kind {
                                SummaryWitnessStepKind::Seed => "seed".to_owned(),
                                SummaryWitnessStepKind::ModeledReceiver => "edge:modeled_receiver".to_owned(),
                                SummaryWitnessStepKind::Edge(kind) => format!("edge:{}", kind.label()),
                                SummaryWitnessStepKind::EndSummaryGap(kind) => format!("end_summary_gap:{}", match kind {
                                    brokk_bifrost_analysis::analyzer::semantic::ReturnTransferKind::Normal => "normal",
                                    brokk_bifrost_analysis::analyzer::semantic::ReturnTransferKind::Exceptional => "exceptional",
                                }),
                            },
                            typed: match row.typed {
                                WitnessStepState::None => OutputWitnessStepState::None,
                                WitnessStepState::ModeledReceiver { operand } => OutputWitnessStepState::ModeledReceiver {
                                    operand: OutputLocatorRow::encode(&operand),
                                },
                            },
                            source: OutputLocatorRow::encode(&row.source.locator),
                            source_procedure: OutputLocatorRow::encode(step.source().procedure().semantics().locator()),
                            source_point: row.source.ordinal,
                            target: row.target.as_ref().map(|point| OutputLocatorRow::encode(&point.locator)),
                            target_point: row.target.as_ref().map(|point| point.ordinal),
                            origin: row.origin.as_ref().map(OutputLocatorRow::encode),
                            boundary: row.boundary.as_ref().map(|value| value.label().to_owned()),
                            proof: match row.proof {
                                ProofStatus::Proven => OutputProofRow::Proven,
                                ProofStatus::Unproven(reason) => OutputProofRow::Unproven(reason.to_string()),
                            },
                            completeness: match row.completeness {
                                EvidenceCompleteness::Complete => OutputCompletenessRow::Complete,
                                EvidenceCompleteness::Partial(reason) => OutputCompletenessRow::Partial(reason.to_string()),
                            },
                            input_fact: row.input_fact,
                            output_fact: row.output_fact,
                        });
                    }
                    witness_paths.push(witnesses.len());
                    witnesses.push(OutputWitnessRow {
                        proven: witness.quality().is_proven(),
                        complete: witness.quality().is_complete(),
                        steps,
                        truncation_cause: witness
                            .truncation_cause()
                            .map(|cause| cause.stable_label().to_owned()),
                        omitted_steps_lower_bound: witness.omitted_steps_lower_bound(),
                        alternatives_truncated: witness.alternatives_truncated(),
                        retained_bytes: witness.retained_bytes(),
                        evidence_expansions: witness.work().evidence_expansions(),
                    });
                }
                origins.push(OutputOriginRow {
                    event: OutputEventRow::encode(origin.origin().value_flow_key()),
                    classes: labels(origin.classes())?,
                    reached_classes: labels(origin.reached_classes())?,
                    witness_paths,
                    certain_path: origin.has_certain_path(),
                    authored_arm_closures: origin
                        .authored_arm_closures()
                        .iter()
                        .map(encode_authored_closure)
                        .collect::<Result<_, _>>()?,
                    frontier_source: origin
                        .frontier_source()
                        .map(|(phase, carrier)| OutputFrontierSourceRow::encode(phase, carrier))
                        .transpose()?,
                });
            }
            // The evidence is ordered by typed keys, whose kinds do not sort
            // like their labels.
            origins.sort_by(|left, right| left.event.cmp(&right.event));
            findings.push(OutputFindingRow {
                model_receipt: (!finding.model_receipt().is_empty())
                    .then(|| finding.model_receipt().clone()),
                sink: OutputEventRow::encode(finding.key().sink()),
                entry: OutputLocatorRow::encode(
                    finding
                        .entry()
                        .point()
                        .locator()
                        .ok_or(OutputProductError::Corrupt)?,
                ),
                classes: labels(finding.classes())?,
                origins,
                path_qualities: finding
                    .path_qualities()
                    .iter()
                    .map(OutputPathQualityRow::from_quality)
                    .collect(),
                proven: finding.is_proven(),
                complete: finding.is_complete(),
                origin_truncated: finding.origins().origin_truncated(),
                witness_truncated: finding.origins().witness_truncated(),
                witness_truncation_cause: finding
                    .origins()
                    .witness_truncation_cause()
                    .map(|cause| cause.stable_label().to_owned()),
                witness_unavailable: finding.origins().witness_unavailable(),
            });
        }
        let work = report.attribution_work();
        let store_crossings = crossings
            .iter()
            .map(|crossing| {
                let witness_path = report
                    .findings()
                    .iter()
                    .flat_map(|finding| finding.origins().evidence())
                    .flat_map(|origin| origin.witnesses())
                    .position(|witness| std::sync::Arc::ptr_eq(witness, &crossing.witness))
                    .ok_or(OutputProductError::Corrupt)?;
                Ok(OutputStoreCrossingRow {
                    source: OutputEventRow::encode(crossing.source.value_flow_key()),
                    original_source: OutputEventRow::encode(
                        crossing.original_source.value_flow_key(),
                    ),
                    sink: OutputEventRow::encode(&crossing.sink),
                    witness_path,
                    write_call: OutputCallRow::encode(&crossing.write_call),
                    read_call: OutputCallRow::encode(&crossing.read_call),
                    write_site: OutputLocatorRow::encode(&crossing.write_site),
                    read_site: OutputLocatorRow::encode(&crossing.read_site),
                    policy: Vec::new(),
                    prefix_steps: crossing.prefix_steps,
                })
            })
            .collect::<Result<Vec<_>, OutputProductError>>()?;
        let barrier_notes = barrier_notes
            .iter()
            .map(|note| {
                Ok(OutputBarrierNoteRow {
                    source: OutputEventRow::encode(note.source.value_flow_key()),
                    sink: OutputEventRow::encode(&note.sink),
                    checks: note
                        .checks
                        .iter()
                        .map(encode_barrier_check)
                        .collect::<Result<_, _>>()?,
                    omitted_lower_bound: note.omitted_lower_bound,
                })
            })
            .collect::<Result<Vec<_>, OutputProductError>>()?;
        let barrier_pairs = barrier_pairs
            .iter()
            .map(|pair| {
                let lenient = Self::encode(plan, anchor, &pair.lenient)?;
                let strict = pair
                    .strict
                    .as_ref()
                    .map(|strict| Self::encode(plan, anchor, strict))
                    .transpose()?;
                Ok(OutputBarrierPairRow {
                    lenient: Box::new(Self::decode(lenient)?),
                    strict: strict.map(Self::decode).transpose()?.map(Box::new),
                })
            })
            .collect::<Result<Vec<_>, OutputProductError>>()?;
        let row = Self {
            version: OUTPUT_REPORT_VERSION,
            anchor: OutputLocatorRow::encode(anchor),
            findings,
            witnesses,
            store_crossings,
            store_seed_evidence: Vec::new(),
            sanitizer_declines: Vec::new(),
            unproven_guard_declines: Vec::new(),
            unproven_decline_policy_labels: Vec::new(),
            kill_selector_gap_policies: Vec::new(),
            barrier_notes,
            barrier_pairs,
            authored_arm_closures: report
                .authored_arm_closures()
                .iter()
                .map(encode_authored_closure)
                .collect::<Result<_, _>>()?,
            fixed_point: report.result().termination().is_fixed_point(),
            complete: report.is_complete(),
            proven_by_authored_summaries: report.is_proven_by_authored_summaries(),
            omitted_findings_lower_bound: report.omitted_findings_lower_bound(),
            retained_witnesses: report.retained_witnesses(),
            retained_witness_steps: report.retained_witness_steps(),
            witness_expansions: report.witness_expansions(),
            retained_witness_bytes: report.retained_witness_bytes(),
            attribution_attempts: work.attempts,
            attribution_steps: work.steps,
            attribution_expansions: work.expansions,
            attribution_candidate_exhaustions: work.candidate_exhaustions,
            attribution_run_exhausted: work.run_exhausted,
        };
        row.validate()?;
        serde_json::to_value(row).map_err(|_| OutputProductError::Corrupt)
    }

    pub fn decode(value: serde_json::Value) -> Result<Self, OutputProductError> {
        if value.get("version").and_then(serde_json::Value::as_u64)
            != Some(u64::from(OUTPUT_REPORT_VERSION))
        {
            return Err(OutputProductError::Corrupt);
        }
        let row: Self = serde_json::from_value(value).map_err(|_| OutputProductError::Corrupt)?;
        row.validate()?;
        Ok(row)
    }

    /// A stored row must still name bound sinks and classes of this compile.
    pub fn decode_for_plan(
        plan: &TaintAnalysisPlan,
        value: serde_json::Value,
    ) -> Result<Self, OutputProductError> {
        let mut row = Self::decode(value)?;
        // A diff-base scan can bind the same sink in a temporary workspace.
        // The unit key identifies the source site and blob, while a semantic
        // locator's mount identifies the absolute root of this run. Remap only
        // that environmental mount after validating the stored row, then
        // require exact membership in the current compiled plan below.
        let bound_mount = plan
            .sinks()
            .iter()
            .filter_map(|binding| plan.value_flow().sink(binding.sink()))
            .map(|sink| sink.key().site())
            .find(|site| {
                OutputLocatorRow::encode(site).with_mount_digest(row.anchor.mount_digest())
                    == row.anchor
            })
            .map(|site| site.mount().digest())
            .ok_or(OutputProductError::Corrupt)?;
        if row.anchor.mount_digest() != bound_mount {
            let mut remapped =
                serde_json::to_value(&row).map_err(|_| OutputProductError::Corrupt)?;
            remount_workspace_json(&mut remapped, row.anchor.mount_digest(), bound_mount)?;
            row = Self::decode(remapped)?;
        }
        let validate_classes = |names: &[String]| {
            let classes = names
                .iter()
                .map(|name| super::SourceClassId::new(name.clone()))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| OutputProductError::Corrupt)?;
            plan.universe()
                .class_set(classes.iter())
                .map_err(|_| OutputProductError::Corrupt)?;
            Ok::<_, OutputProductError>(())
        };
        for finding in &row.findings {
            sink_in(plan, &finding.sink)?;
            validate_classes(&finding.classes)?;
            for origin in &finding.origins {
                validate_classes(&origin.classes)?;
                validate_classes(&origin.reached_classes)?;
            }
        }
        Ok(row)
    }

    /// The report-side completeness needed for publication. The policy
    /// prefix must also check store seeding, diagnostics and execution work.
    pub fn report_evidence_complete(&self) -> bool {
        (self.complete || self.proven_by_authored_summaries)
            && !self.attribution_run_exhausted
            && self.omitted_findings_lower_bound == 0
            && self.barrier_notes.iter().all(|note| {
                note.omitted_lower_bound == 0
                    && note.checks.iter().all(|check| {
                        !matches!(check.decision, OutputBarrierDecisionRow::Undecided(_))
                    })
            })
            && self.findings.iter().all(|finding| {
                finding.complete
                    && !finding.origin_truncated
                    && !finding.witness_truncated
                    && !finding.witness_unavailable
            })
            && self.witnesses.iter().all(|witness| {
                witness.truncation_cause.is_none() && !witness.alternatives_truncated
            })
    }

    pub fn validate(&self) -> Result<(), OutputProductError> {
        let valid_classes = |classes: &[String]| {
            classes.windows(2).all(|pair| pair[0] < pair[1])
                && classes
                    .iter()
                    .all(|name| super::SourceClassId::new(name.clone()).is_ok())
        };
        if self.version != OUTPUT_REPORT_VERSION
            || (self.complete && !self.fixed_point)
            || (self.complete && self.proven_by_authored_summaries)
        {
            return Err(OutputProductError::Corrupt);
        }
        if self.retained_witnesses != self.witnesses.len()
            || self.retained_witness_steps
                != self
                    .witnesses
                    .iter()
                    .map(|witness| witness.steps.len())
                    .sum::<usize>()
            || (self.complete && self.omitted_findings_lower_bound != 0)
            || (!self.proven_by_authored_summaries && !self.authored_arm_closures.is_empty())
        {
            return Err(OutputProductError::Corrupt);
        }
        for closure in &self.authored_arm_closures {
            closure.validate()?;
        }
        for crossing in &self.store_crossings {
            crossing.source.validate()?;
            crossing.original_source.validate()?;
            crossing.sink.validate()?;
            crossing.write_call.decode()?;
            crossing.read_call.decode()?;
            crossing.write_site.clone().decode()?;
            crossing.read_site.clone().decode()?;
            for policy in &crossing.policy {
                if policy.policy_id.is_empty()
                    || !policy.source_endpoint.is_object()
                    || !policy.write_endpoint.is_object()
                    || !policy.read_endpoint.is_object()
                    || policy.write_channel.store.is_empty()
                    || policy.read_channel.store.is_empty()
                {
                    return Err(OutputProductError::Corrupt);
                }
                for dimension in [
                    &policy.write_channel.instance,
                    &policy.write_channel.key,
                    &policy.read_channel.instance,
                    &policy.read_channel.key,
                ] {
                    if let OutputStoreDimensionRow::Proven(digests) = dimension
                        && (digests.is_empty() || digests.windows(2).any(|pair| pair[0] >= pair[1]))
                    {
                        return Err(OutputProductError::Corrupt);
                    }
                }
            }
            if crossing.source.kind != "source"
                || crossing.original_source.kind != "source"
                || crossing.sink.kind != "sink"
                || crossing.sink.site != self.anchor
                || crossing.witness_path >= self.witnesses.len()
                || crossing.prefix_steps > self.witnesses[crossing.witness_path].steps.len()
            {
                return Err(OutputProductError::Corrupt);
            }
        }
        for evidence in &self.store_seed_evidence {
            evidence.read.validate()?;
            if evidence.read.kind != "source"
                || !self.retains_origin_event(&evidence.read)
                || evidence
                    .write_sites
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
                || evidence
                    .origin_sites
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
            {
                return Err(OutputProductError::Corrupt);
            }
            for site in evidence.write_sites.iter().chain(&evidence.origin_sites) {
                site.clone().decode()?;
            }
        }
        if self
            .kill_selector_gap_policies
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || self
                .unproven_decline_policy_labels
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(OutputProductError::Corrupt);
        }
        if self
            .unproven_guard_declines
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(OutputProductError::Corrupt);
        }
        for decline in &self.unproven_guard_declines {
            decline.procedure.clone().decode()?;
            if decline.policy.is_empty()
                || decline.removes.windows(2).any(|pair| pair[0] >= pair[1])
            {
                return Err(OutputProductError::Corrupt);
            }
        }
        for decline in &self.sanitizer_declines {
            if decline.policies.is_empty()
                || decline.policies.windows(2).any(|pair| pair[0] >= pair[1])
                || decline.removes.windows(2).any(|pair| pair[0] >= pair[1])
            {
                return Err(OutputProductError::Corrupt);
            }
            decline.point.clone().decode()?;
            decline.location.clone().decode()?;
            if decline.label.is_empty()
                || !self.retains_sanitizer_step(&decline.point, decline.point_id, decline.target_id)
            {
                return Err(OutputProductError::Corrupt);
            }
        }
        if self
            .sanitizer_declines
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
        {
            return Err(OutputProductError::Corrupt);
        }
        for note in &self.barrier_notes {
            note.source.validate()?;
            note.sink.validate()?;
            if note.source.kind != "source"
                || note.sink.kind != "sink"
                || note.sink.site != self.anchor
            {
                return Err(OutputProductError::Corrupt);
            }
            for check in &note.checks {
                check.validate()?;
            }
        }
        for pair in &self.barrier_pairs {
            pair.lenient.validate()?;
            if pair.lenient.anchor != self.anchor {
                return Err(OutputProductError::Corrupt);
            }
            if let Some(strict) = &pair.strict {
                strict.validate()?;
                if strict.anchor != self.anchor {
                    return Err(OutputProductError::Corrupt);
                }
            }
        }
        self.anchor.clone().decode()?;
        let mut referenced_witnesses = vec![false; self.witnesses.len()];
        for witness in &self.witnesses {
            if witness.truncation_cause.is_some() != (witness.omitted_steps_lower_bound > 0) {
                return Err(OutputProductError::Corrupt);
            }
            if witness.truncation_cause.as_ref().is_some_and(|cause| {
                !matches!(
                    cause.as_str(),
                    "reconstruction_step_limit"
                        | "reconstruction_expansion_limit"
                        | "reusable_summary_omitted"
                        | "retention_exhausted"
                )
            }) {
                return Err(OutputProductError::Corrupt);
            }
            for step in &witness.steps {
                step.source.clone().decode()?;
                step.source_procedure.clone().decode()?;
                if let Some(target) = &step.target {
                    target.clone().decode()?;
                }
                if let Some(origin) = &step.origin {
                    origin.clone().decode()?;
                }
                match (&step.kind[..], &step.typed) {
                    (
                        "edge:modeled_receiver",
                        OutputWitnessStepState::ModeledReceiver { operand },
                    ) => {
                        operand.clone().decode()?;
                        let call = step.origin.as_ref().ok_or(OutputProductError::Corrupt)?;
                        if !operand.is_nonempty_span_within(call) {
                            return Err(OutputProductError::Corrupt);
                        }
                    }
                    ("edge:modeled_receiver", _)
                    | (_, OutputWitnessStepState::ModeledReceiver { .. }) => {
                        return Err(OutputProductError::Corrupt);
                    }
                    _ => {}
                }
                if !matches!(
                    step.kind.as_str(),
                    "seed"
                        | "edge:modeled_receiver"
                        | "edge:normal"
                        | "edge:conditional_true"
                        | "edge:conditional_false"
                        | "edge:switch_case"
                        | "edge:loop_back"
                        | "edge:exceptional"
                        | "edge:cleanup"
                        | "edge:async_normal"
                        | "edge:async_exceptional"
                        | "edge:call_to_entry"
                        | "edge:normal_return"
                        | "edge:exceptional_return"
                        | "edge:call_to_normal_continuation"
                        | "edge:call_to_exceptional_continuation"
                        | "end_summary_gap:normal"
                        | "end_summary_gap:exceptional"
                ) {
                    return Err(OutputProductError::Corrupt);
                }
                if step.input_fact != 0 || step.output_fact != 0 {
                    return Err(OutputProductError::Corrupt);
                }
            }
        }
        for finding in &self.findings {
            if finding.model_receipt.as_ref().is_some_and(|receipt| {
                !brokk_bifrost_flow_api::model_attribution::model_receipt_valid(receipt)
                    || receipt.is_empty()
            }) {
                return Err(OutputProductError::Corrupt);
            }
            finding.sink.validate()?;
            if finding.sink.kind != "sink" || finding.sink.site != self.anchor {
                return Err(OutputProductError::Corrupt);
            }
            if finding.witness_truncated != finding.witness_truncation_cause.is_some() {
                return Err(OutputProductError::Corrupt);
            }
            if finding
                .witness_truncation_cause
                .as_ref()
                .is_some_and(|cause| {
                    !matches!(
                        cause.as_str(),
                        "collection_budget"
                            | "quality_not_retained"
                            | "reconstruction_step_limit"
                            | "reconstruction_expansion_limit"
                            | "reusable_summary_omitted"
                            | "retention_exhausted"
                    )
                })
            {
                return Err(OutputProductError::Corrupt);
            }
            if !valid_classes(&finding.classes) {
                return Err(OutputProductError::Corrupt);
            }
            let mut frontier = PathQualityFrontier::default();
            for row in &finding.path_qualities {
                frontier.insert(row.quality());
            }
            let canonical = frontier
                .iter()
                .map(OutputPathQualityRow::from_quality)
                .collect::<Vec<_>>();
            if finding.path_qualities.is_empty() || finding.path_qualities != canonical {
                return Err(OutputProductError::Corrupt);
            }
            finding.entry.clone().decode()?;
            if finding
                .origins
                .windows(2)
                .any(|pair| pair[0].event >= pair[1].event)
            {
                return Err(OutputProductError::Corrupt);
            }
            for origin in &finding.origins {
                origin.event.validate()?;
                for closure in &origin.authored_arm_closures {
                    closure.validate()?;
                }
                if let Some(frontier) = &origin.frontier_source {
                    frontier.validate()?;
                }
                if origin.event.kind != "source"
                    || origin
                        .witness_paths
                        .iter()
                        .any(|&index| index >= self.witnesses.len())
                    || origin
                        .witness_paths
                        .windows(2)
                        .any(|pair| pair[0] >= pair[1])
                    || !valid_classes(&origin.classes)
                    || !valid_classes(&origin.reached_classes)
                {
                    return Err(OutputProductError::Corrupt);
                }
                for &index in &origin.witness_paths {
                    if referenced_witnesses[index] {
                        return Err(OutputProductError::Corrupt);
                    }
                    referenced_witnesses[index] = true;
                }
            }
        }
        if referenced_witnesses.contains(&false) {
            return Err(OutputProductError::Corrupt);
        }
        for crossing in &self.store_crossings {
            if !self.findings.iter().any(|finding| {
                finding.sink == crossing.sink
                    && finding.origins.iter().any(|origin| {
                        origin.event == crossing.source
                            && origin.witness_paths.contains(&crossing.witness_path)
                    })
            }) {
                return Err(OutputProductError::Corrupt);
            }
        }
        Ok(())
    }
}

fn encode_authored_closure(
    value: &AuthoredArmClosure,
) -> Result<OutputAuthoredClosureRow, OutputProductError> {
    let call = value.call().locator().ok_or(OutputProductError::Corrupt)?;
    let context = value
        .call_context()
        .calls()
        .iter()
        .map(|call| {
            call.locator()
                .map(OutputLocatorRow::encode)
                .ok_or(OutputProductError::Corrupt)
        })
        .collect::<Result<_, _>>()?;
    let origin = value.origin();
    Ok(OutputAuthoredClosureRow {
        call: OutputLocatorRow::encode(call),
        context,
        context_truncated: value.call_context().was_truncated(),
        target: OutputLocatorRow::encode(value.target()),
        model: origin.model().as_str().to_owned(),
        content: origin.content().digest(),
        contract_version: origin.contract_version(),
        covers_overrides: origin.covers_overrides(),
    })
}

fn encode_barrier_check(
    check: &ValueTypeBarrierCheck,
) -> Result<OutputBarrierCheckRow, OutputProductError> {
    let observation = &check.observation;
    let value = observation
        .point()
        .procedure()
        .value_handle(observation.value())
        .ok_or(OutputProductError::Corrupt)?;
    let identity = brokk_bifrost_analysis::analyzer::semantic::DurableValueIdentity::of(&value)
        .map_err(|_| OutputProductError::Corrupt)?;
    let procedure = observation.point().procedure();
    let semantics = procedure.semantics();
    let semantic_value = semantics
        .value(observation.value())
        .ok_or(OutputProductError::Corrupt)?;
    let mapping = semantics
        .source_mapping(semantic_value.source)
        .ok_or(OutputProductError::Corrupt)?;
    let span = semantics
        .source_mapping(semantics.source())
        .ok_or(OutputProductError::Corrupt)?
        .locator
        .anchor()
        .span();
    Ok(OutputBarrierCheckRow {
        id: check.id.to_string(),
        point: OutputLocatorRow::encode(
            observation
                .point()
                .locator()
                .ok_or(OutputProductError::Corrupt)?,
        ),
        value: OutputValueIdentityRow {
            locator: OutputLocatorRow::encode(&identity.locator),
            role: identity.role.to_string(),
            ordinal: identity.ordinal,
        },
        value_location: OutputLocatorRow::encode(&mapping.locator),
        mapping_kind: mapping.kind.label().to_owned(),
        procedure: format!(
            "{:?} [{}..{}]",
            procedure.id(),
            span.start_byte(),
            span.end_byte()
        ),
        value_id: semantic_value.id.get(),
        name: match &semantic_value.kind {
            brokk_bifrost_analysis::analyzer::semantic::SemanticValueKind::Parameter {
                name: Some(name),
                ..
            } if name.len() <= 256 => Some(name.to_string()),
            _ => None,
        },
        phase: match observation.phase() {
            brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::BeforeEffects => {
                "before_effects"
            }
            brokk_bifrost_analysis::analyzer::semantic::ObservationPhase::AfterEffects => {
                "after_effects"
            }
        }
        .to_owned(),
        predicate: check.predicate,
        decision: check.decision.into(),
    })
}

fn sink_in(
    plan: &TaintAnalysisPlan,
    event: &OutputEventRow,
) -> Result<ValueFlowSinkId, OutputProductError> {
    if event.kind != "sink" {
        return Err(OutputProductError::Corrupt);
    }
    plan.sinks()
        .iter()
        .map(|binding| binding.sink())
        .find(|&sink| {
            plan.value_flow()
                .sink(sink)
                .is_some_and(|bound| event.matches(bound.key()))
        })
        .ok_or(OutputProductError::Corrupt)
}
