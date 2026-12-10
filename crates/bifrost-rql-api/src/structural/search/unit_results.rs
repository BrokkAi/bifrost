//! What one evaluation unit produced, and the merge of several units.
//!
//! The physical-plan arithmetic (`unit_step_output_caps`) and the row-byte
//! estimate need executor internals, so the methods that use them go through
//! the [`RqlEngine`](crate::engine::RqlEngine) seam.

use super::MergedLimit;
use super::detailed_result::DetailedSelectorResult;
use super::unit_limits::{
    StepOutputCap, assert_uncounted_steps_are_incomplete, reached_limit_counters,
};
use super::unit_rows::{BoundedCallAnswer, UnitRow, UnitRowEvidence, UnitRowItem};
use crate::engine::engine;
use crate::query::{CodeQuery, PlanPartitioning};
use crate::structural::results::*;
use brokk_bifrost_core::analyzer::reuse_verdict::{CarriesReuseVerdict, ReuseVerdict};
use brokk_bifrost_core::execution_memory_budget::MemoryReservation;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// One selector unit's execution, both ways.
///
/// `unit` is the publishable projection of the rows -- what the merge sums,
/// what the caps are checked against, and what is stored under the unit's read
/// set. `detailed` is the same execution's live rows and evidence, which the
/// selector compiler reads instead because a selected site is derived from a
/// row's own typed value rather than from the projection's scalars, and it
/// still carries the one-shot semantic receipt the caller must charge.
#[derive(Debug)]
pub struct SelectorUnitExecution {
    pub unit: UnitExecutionResult,
    pub detailed: DetailedSelectorResult,
}

/// What one evaluation unit produced.
///
/// `work` is the caller-facing measurement and `budgeted_work` the lanes it
/// drops; a merge sums both, because a cap the merge cannot see is a
/// truncation the sliced run cannot detect.
///
/// `Clone` because a published unit is reused by merging its product again on
/// a later run, and the merge consumes what it merges; serde because a
/// published unit outlives its process in the analyzer cache (Milestone 3),
/// where this is the whole of the row's product column.
#[derive(Debug, Serialize, Deserialize)]
pub struct UnitExecutionResult {
    /// Exact operand-zero emptiness, before exclusion and suffix projection.
    /// A merge requires this proof from every seed before skipping the rights.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub except_left_complete_empty: Option<bool>,
    pub rows: Vec<UnitRow>,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    pub completion: CodeQueryCompletion,
    /// Exhaustive attribution of rows omitted by this execution.
    pub gap_receipt: GapReceipt,
    /// Bounded producer observations, separate from the proof receipt.
    #[serde(default, skip_serializing_if = "GapSiteAccumulator::is_empty")]
    pub gap_sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub depth_bound_status: Option<DepthBoundStatus>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depth_answers: Vec<BoundedCallAnswer>,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub truncated: bool,
    /// The execution's reuse verdict. Not persisted: only a unit whose
    /// receipt is bounded is published, so a stored unit is `Content`.
    #[serde(skip)]
    pub reuse: ReuseVerdict,
    /// Optional memory reservation holding the tracked bytes of `rows` against
    /// the execution's `ExecutionMemoryBudget` until this result is dropped.
    #[serde(skip)]
    pub memory_reservation: Option<Arc<MemoryReservation>>,
}

impl Clone for UnitExecutionResult {
    fn clone(&self) -> Self {
        Self {
            except_left_complete_empty: self.except_left_complete_empty,
            rows: self.rows.clone(),
            work: self.work,
            budgeted_work: self.budgeted_work.clone(),
            completion: self.completion.clone(),
            gap_receipt: self.gap_receipt.clone(),
            gap_sites: self.gap_sites.clone(),
            depth_bound_status: self.depth_bound_status,
            depth_answers: self.depth_answers.clone(),
            diagnostics: self.diagnostics.clone(),
            truncated: self.truncated,
            reuse: self.reuse,
            memory_reservation: None,
        }
    }
}

impl CarriesReuseVerdict for UnitExecutionResult {
    fn reuse_verdict(&self) -> ReuseVerdict {
        self.reuse
    }
}

impl UnitExecutionResult {
    /// Join independently reported coverage, releasing any owner proof it
    /// invalidates. The incoming coverage has no transferable owner charge.
    #[doc(hidden)]
    pub fn union_unowned_gap_receipt(&mut self, incoming: GapReceipt) {
        union_unowned_gap_receipt(
            &mut self.gap_receipt,
            &mut self.memory_reservation,
            &mut None,
            incoming,
        );
    }

    /// A no-gap receipt cannot accompany evidence of incomplete rows.
    pub fn gap_receipt_is_consistent(&self) -> bool {
        match &self.gap_receipt {
            GapReceipt::Gap(GapAttribution::Unknown | GapAttribution::UnknownWithCauses(_)) => true,
            GapReceipt::Gap(
                GapAttribution::Files(paths) | GapAttribution::FilesWithCauses { files: paths, .. },
            ) => {
                !self.truncated
                    && !matches!(
                        self.completion,
                        CodeQueryCompletion::Cancelled | CodeQueryCompletion::Invalid { .. }
                    )
                    && self.diagnostics.iter().all(|diagnostic| {
                        if diagnostic.impact == CodeQueryDiagnosticImpact::Invalid {
                            return false;
                        }
                        if diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete {
                            return true;
                        }
                        let cause_accounted = match &self.gap_receipt {
                            GapReceipt::Gap(GapAttribution::FilesWithCauses { causes, .. }) => {
                                causes.contains_diagnostic(diagnostic.code)
                            }
                            _ => true,
                        };
                        cause_accounted
                            && diagnostic.cause_codes.is_empty()
                            && diagnostic.exhausted_roots.is_empty()
                            && diagnostic
                                .incompleteness_inventory()
                                .all(|cause| cause == Incompleteness::Content)
                            && diagnostic
                                .withheld_rows_path
                                .as_deref()
                                .is_some_and(|path| {
                                    paths.paths().iter().any(|file| file.as_str() == path)
                                })
                    })
            }
            GapReceipt::NoGap => {
                !self.truncated
                    && matches!(
                        self.completion,
                        CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
                    )
                    && self.diagnostics.iter().all(|diagnostic| {
                        diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete
                    })
            }
        }
    }

    /// Assert the receipt invariant where a producer constructs a unit.
    pub fn checked_gap_receipt(self) -> Self {
        assert!(
            self.gap_receipt_is_consistent(),
            "an incomplete unit must carry a gap receipt"
        );
        self
    }

    /// Release the extra projection charge after the paired selector detail
    /// and its evidence have been consumed.
    #[doc(hidden)]
    pub fn release_selector_detail_charge(&mut self) {
        if let Some(reservation) = self.memory_reservation.as_mut().and_then(Arc::get_mut) {
            let bytes: usize = self
                .rows
                .iter()
                .map(|row| engine().estimated_unit_row_bytes(row))
                .sum();
            let bytes = bytes.saturating_add(self.gap_receipt.estimated_branch_owner_bytes());
            reservation.release(reservation.bytes().saturating_sub(bytes));
        }
    }

    /// Member identities and frontier endpoints count toward batch retention,
    /// even when the final selector projects an empty answer.
    #[doc(hidden)]
    pub fn depth_answer_row_count(&self) -> usize {
        self.depth_answers.iter().fold(0_usize, |count, answer| {
            count
                .saturating_add(1)
                .saturating_add(answer.members.len())
                .saturating_add(answer.frontier.len().saturating_mul(2))
                .saturating_add(answer.undecided_frontier.len())
        })
    }

    /// Persisted unit products must retain one work slot per physical step.
    pub fn has_valid_step_outputs(&self, query: &CodeQuery) -> bool {
        self.budgeted_work
            .step_outputs
            .as_ref()
            .is_some_and(|counts| counts.len() == engine().unit_step_output_caps(query).len())
    }

    /// Ordinary operand plans execute directly, rather than through flattened
    /// per-seed union leaves. Validate against that physical counter layout.
    pub fn reached_ordinary_plan_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
    ) -> Option<MergedLimit> {
        reached_limit_counters(
            &self.work,
            &self.budgeted_work,
            self.truncated,
            self.rows.len(),
            1,
            &engine().ordinary_plan_step_output_caps(query),
            limits,
            limits.max_pipeline_rows,
            query.limit,
        )
    }

    /// Check a stored unit's own work without copying its rows.
    pub fn reached_limit(
        &self,
        query: &CodeQuery,
        limits: &CodeQueryExecutionLimits,
        step_pipeline_rows: usize,
        result_limit: usize,
    ) -> Option<MergedLimit> {
        let partitioning = PlanPartitioning::classify(&query.plan);
        let fair_share_divisor = match partitioning {
            PlanPartitioning::BySeedUnion
            | PlanPartitioning::BySeedSetUnion
            | PlanPartitioning::BySeedExcept => PlanPartitioning::fair_share_divisor(&query.plan)
                .expect("a seed-partitioned set has a checked fair-share divisor"),
            PlanPartitioning::BySeed
            | PlanPartitioning::Prefix { .. }
            | PlanPartitioning::Whole(_) => 1,
        };
        assert_uncounted_steps_are_incomplete(
            &self.budgeted_work,
            self.truncated,
            &self.diagnostics,
        );
        reached_limit_counters(
            &self.work,
            &self.budgeted_work,
            self.truncated,
            self.rows.len(),
            fair_share_divisor,
            &engine().unit_step_output_caps(query),
            limits,
            step_pipeline_rows,
            result_limit,
        )
    }
}

/// The rows several units produced, merged into the vector one whole execution
/// would have produced.
#[derive(Debug)]
pub struct MergedUnitRows {
    /// Union of all withheld-row evidence, independent of diagnostics.
    pub gap_receipt: GapReceipt,
    pub gap_sites: GapSiteAccumulator<CodeQueryDiagnosticCode>,
    pub items: Vec<UnitRowItem>,
    pub evidence: Vec<UnitRowEvidence>,
    pub work: CodeQueryExecutionWork,
    pub budgeted_work: CodeQueryBudgetedWork,
    pub diagnostics: Vec<CodeQueryDiagnostic>,
    pub truncated: bool,
    pub depth_bound_status: Option<DepthBoundStatus>,
    #[doc(hidden)]
    pub fair_share_divisor: usize,
    #[doc(hidden)]
    pub step_output_caps: Vec<Option<StepOutputCap>>,
    /// The merged units' joined reuse verdict.
    pub reuse: ReuseVerdict,
    /// Keeps the merged payload charged through policy consumption.
    pub memory_reservation: Option<Arc<MemoryReservation>>,
    /// Separately held so widening can discard this proof without releasing
    /// the rows, even when another holder shares either reservation.
    #[doc(hidden)]
    pub owner_reservation: Option<Arc<MemoryReservation>>,
}

/// Join coverage which carries no owner reservation. An incoming owner proof
/// cannot be retained without its own charge, so widen it before the join.
/// Shared reservations remain charged until their other holders release them.
#[doc(hidden)]
pub fn union_unowned_gap_receipt(
    receipt: &mut GapReceipt,
    reservation: &mut Option<Arc<MemoryReservation>>,
    owner_reservation: &mut Option<Arc<MemoryReservation>>,
    incoming: GapReceipt,
) {
    let before = receipt.estimated_branch_owner_bytes();
    let mut incoming = incoming;
    incoming.discard_branch_owners();
    *receipt = std::mem::replace(receipt, GapReceipt::NoGap).union(incoming);
    release_discarded_owner_charge(reservation, owner_reservation, before, receipt);
}

fn release_discarded_owner_charge(
    reservation: &mut Option<Arc<MemoryReservation>>,
    owner_reservation: &mut Option<Arc<MemoryReservation>>,
    before: usize,
    receipt: &GapReceipt,
) {
    let discarded = before.saturating_sub(receipt.estimated_branch_owner_bytes());
    if discarded == before && discarded > 0 && owner_reservation.is_some() {
        owner_reservation.take();
    } else if let Some(reservation) = owner_reservation.as_mut().and_then(Arc::get_mut) {
        reservation.release(discarded);
    } else if owner_reservation.is_none()
        && let Some(reservation) = reservation.as_mut().and_then(Arc::get_mut)
    {
        reservation.release(discarded);
    }
}

impl MergedUnitRows {
    /// Join independently reported coverage with no transferable owner charge.
    #[doc(hidden)]
    pub fn union_unowned_gap_receipt(&mut self, incoming: GapReceipt) {
        union_unowned_gap_receipt(
            &mut self.gap_receipt,
            &mut self.memory_reservation,
            &mut self.owner_reservation,
            incoming,
        );
    }
    /// The completion these merged rows support, derived exactly as
    /// `CodeQueryResult::completion` derives one.
    pub fn completion(&self) -> CodeQueryCompletion {
        self.gap_receipt
            .effective_completion(code_query_completion(self.truncated, &self.diagnostics))
    }

    /// Withdraw a negative depth certification, for a product whose answer
    /// a coordinator found incomplete after the merge.
    pub fn mark_depth_unknown(&mut self) {
        if self.depth_bound_status == Some(DepthBoundStatus::NotReached) {
            self.depth_bound_status = Some(DepthBoundStatus::Unknown);
        }
    }

    /// Stop a merged product without certifying an absent frontier.
    pub fn mark_truncated(&mut self) {
        self.union_unowned_gap_receipt(GapReceipt::Gap(GapAttribution::Unknown));
        self.truncated = true;
        if self.depth_bound_status == Some(DepthBoundStatus::NotReached) {
            self.depth_bound_status = Some(DepthBoundStatus::Unknown);
        }
    }

    /// Apply the root result limit after merging all seed partitions.
    pub fn apply_result_limit(&mut self, limit: usize) {
        let result_limit = self
            .diagnostics
            .iter()
            .position(|diagnostic| diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached);
        if let Some(first) = result_limit {
            let mut origins = self.diagnostics[first].origin_paths.clone();
            for duplicate in self.diagnostics.extract_if(first + 1.., |diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::ResultLimitReached
            }) {
                origins.merge(duplicate.origin_paths());
            }
            self.diagnostics[first].origin_paths = origins;
        }
        let owner_bytes = self.gap_receipt.estimated_branch_owner_bytes();
        let at_limit = self
            .gap_receipt
            .widen_at_result_limit(self.items.len(), limit);
        release_discarded_owner_charge(
            &mut self.memory_reservation,
            &mut self.owner_reservation,
            owner_bytes,
            &self.gap_receipt,
        );
        if self.items.len() > limit || at_limit {
            self.items.truncate(limit);
            self.evidence.truncate(limit);
            self.mark_truncated();
            if result_limit.is_none() {
                engine().push_result_limit_diagnostic(&mut self.diagnostics, limit);
            }
        }
    }

    /// The merged evidence as the executor's own type, against `root`.
    pub fn detailed_evidence(&self, root: &Path) -> Vec<DetailedCodeQueryEvidence> {
        self.evidence
            .iter()
            .enumerate()
            .map(|(result_index, evidence)| evidence.to_detailed(root, result_index))
            .collect()
    }

    /// Whether any summed lane reached the cap a whole execution enforces.
    ///
    /// `limits` and `result_limit` are the caller's own budget -- the budget
    /// the merged product must be as good as -- not whatever budget each unit
    /// happened to execute under. The comparisons are `>=` rather than `>` at
    /// every lane the executor tests with `>`, because a sum that exactly
    /// reaches a cap is already a sum that cannot prove the whole run had
    /// headroom. An eligible union's leaves bypass fair branch shares, so
    /// physical lanes are compared with the original cap divided by the
    /// maximum nested fair-share divisor. Semantic lanes remain unchanged.
    ///
    /// The lanes are paired the way the executor charges them:
    /// `import_files_resolved` shares `max_scanned_files` with the seed scan,
    /// `provenance_steps` and `import_edges_resolved` share
    /// `max_pipeline_rows` with the pipeline, and `examined_references`
    /// shares `max_fact_nodes` with fact loading.
    pub fn reached_limit(
        &self,
        limits: &CodeQueryExecutionLimits,
        result_limit: usize,
    ) -> Option<MergedLimit> {
        assert_uncounted_steps_are_incomplete(
            &self.budgeted_work,
            self.truncated,
            &self.diagnostics,
        );
        reached_limit_counters(
            &self.work,
            &self.budgeted_work,
            self.truncated,
            self.items.len(),
            self.fair_share_divisor,
            &self.step_output_caps,
            limits,
            limits.max_pipeline_rows,
            result_limit,
        )
    }
}

/// Expected physical counter slots in a persisted query-unit product.
pub fn unit_plan_node_count(query: &CodeQuery) -> usize {
    engine().unit_step_output_caps(query).len()
}
