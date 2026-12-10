use super::MergedLimit;
use crate::{query::*, structural::results::*};
use brokk_bifrost_analysis::analyzer::semantic::provider::SemanticBudgetDimension;
use brokk_bifrost_analysis::analyzer::*;
use brokk_bifrost_core::path_utils::rel_path_string;
/// The output allowance of one physical pipeline step.
#[derive(Debug, Clone, Copy)]
pub enum StepOutputCap {
    PipelineRows,
    Terminal(usize),
}

impl StepOutputCap {
    pub fn resolve(self, max_pipeline_rows: usize) -> usize {
        match self {
            Self::PipelineRows => max_pipeline_rows,
            Self::Terminal(cap) => cap,
        }
    }
}

/// Remaining physical allowance for sequential units or union leaves.
/// Semantic limits pass through: SemanticBudget's contract bounds resident
/// admission; its cumulative work is telemetry, not a cumulative limit.
#[doc(hidden)]
pub fn remaining_unit_limits(
    limits: CodeQueryExecutionLimits,
    _work: &CodeQueryExecutionWork,
    budgeted: &CodeQueryBudgetedWork,
) -> Option<CodeQueryExecutionLimits> {
    remaining_limits(limits, budgeted, false)
}

/// A flattened seed-union leaf can revisit an already admitted file even if
/// no file or source-byte allowance remains. New scan charges are checked
/// against those limits. Fact and other lanes retain their positive entry guard.
#[doc(hidden)]
pub fn remaining_seed_union_leaf_limits(
    limits: CodeQueryExecutionLimits,
    budgeted: &CodeQueryBudgetedWork,
) -> Option<CodeQueryExecutionLimits> {
    remaining_limits(limits, budgeted, true)
}

fn remaining_limits(
    limits: CodeQueryExecutionLimits,
    budgeted: &CodeQueryBudgetedWork,
    allow_empty_scan_lanes: bool,
) -> Option<CodeQueryExecutionLimits> {
    let subtract =
        |cap: usize, used: u64| cap.saturating_sub(usize::try_from(used).unwrap_or(usize::MAX));
    let remaining = CodeQueryExecutionLimits {
        max_scanned_files: subtract(
            limits.max_scanned_files,
            budgeted
                .admission
                .scanned_files
                .max(budgeted.import_files_resolved),
        ),
        max_scanned_source_bytes: subtract(
            limits.max_scanned_source_bytes,
            budgeted.admission.scanned_source_bytes,
        ),
        max_call_answers: subtract(limits.max_call_answers, budgeted.admission.call_answers),
        max_fact_nodes: subtract(limits.max_fact_nodes, budgeted.admission.fact_nodes),
        max_pipeline_rows: subtract(
            limits.max_pipeline_rows,
            budgeted
                .admission
                .pipeline_rows
                .max(budgeted.provenance_steps)
                .max(budgeted.import_edges_resolved),
        ),
        ..limits
    };
    ((allow_empty_scan_lanes
        || (remaining.max_scanned_files > 0 && remaining.max_scanned_source_bytes > 0))
        && remaining.max_fact_nodes > 0
        && remaining.max_call_answers > 0
        && remaining.max_pipeline_rows > 0)
        .then_some(remaining)
}
/// The order the five `analyzed_files()` seed families enumerate files in.
///
/// Exposed so a caller that executes one unit per seed file can put its units
/// in the order the merge requires without restating the comparator.
#[doc(hidden)]
pub fn seed_file_order(left: &ProjectFile, right: &ProjectFile) -> std::cmp::Ordering {
    left.cmp(right)
}
/// The order the structural seed enumerates files in: the workspace-relative
/// path string, then the language.
///
/// This is deliberately not [`seed_file_order`]: the two comparators can
/// disagree, and a merge must use the family's own.
#[doc(hidden)]
pub fn structural_seed_file_order(left: &ProjectFile, right: &ProjectFile) -> std::cmp::Ordering {
    rel_path_string(left)
        .cmp(&rel_path_string(right))
        .then_with(|| {
            brokk_bifrost_analysis::analyzer::common::language_for_file(left)
                .cmp(&brokk_bifrost_analysis::analyzer::common::language_for_file(right))
        })
}
/// The files one plan's seed enumeration walks, in that family's own order.
///
/// A caller that executes one unit per seed file must enumerate exactly the
/// files the whole execution's seed scan would have enumerated, in exactly the
/// order the merge requires. Both answers are properties of the plan's source
/// -- which languages it admits and which comparator its scanner sorts by --
/// so they are stated here rather than restated by every caller.
///
/// `files` is the analyzer's whole analyzed file set. Only the language filter
/// is applied: a seed's `where` globs narrow the enumeration too, but the
/// scanner applies them itself on every unit, and a unit that yields no row
/// still records the reads that prove it yields none.
///
/// An eligible union enumerates the union of its leaf language filters and
/// uses their common comparator. An eligible except enumerates the union of
/// every branch's language filters, because the whole execution evaluates
/// each subtrahend over its own files and a unit must account for that work
/// and its diagnostics, and orders them by its innermost minuend's
/// comparator, which is the order its rows merge in. Other `Set` sources are [`Whole`] by
/// classification and never reach this function.
///
/// [`Whole`]: crate::query::PlanPartitioning::Whole
#[doc(hidden)]
pub fn plan_seed_files(plan: &CodeQueryPlan, files: &[ProjectFile]) -> Vec<ProjectFile> {
    let effective_plan = plan.with_intrinsic_language_scopes();
    let mut plan = effective_plan.as_ref();
    while let CodeQueryPlanSource::CallReachability(relation) = &plan.source {
        plan = &relation.sources;
    }
    let (leaves, structural) = match PlanPartitioning::classify_for_prefix(plan) {
        PlanPartitioning::BySeedUnion => {
            let leaves = PlanPartitioning::union_leaf_plans(plan)
                .expect("seed-union enumeration requires an eligible union plan")
                .into_iter()
                .map(|(leaf, _, _)| leaf)
                .collect::<Vec<_>>();
            let structural = seed_languages(
                leaves
                    .first()
                    .expect("an eligible union has at least one leaf"),
            )
            .1;
            (leaves, structural)
        }
        PlanPartitioning::BySeedExcept | PlanPartitioning::BySeedSetUnion => {
            let mut minuend =
                if PlanPartitioning::classify(plan) == PlanPartitioning::BySeedSetUnion {
                    plan
                } else {
                    PlanPartitioning::except_minuend_leaf(plan)
                        .expect("an eligible except has a minuend")
                };
            // The classifier proved that every leaf uses this comparator.
            // An admitted union minuend has no comparator of its own; select its first
            // authored leaf without changing the tree executed in each unit.
            while let CodeQueryPlanSource::Set { branches, .. } = &minuend.source {
                minuend = branches.first().expect("a set has branches");
            }
            let structural = seed_languages(minuend).1;
            let mut leaves = Vec::new();
            let mut pending = vec![plan];
            while let Some(current) = pending.pop() {
                match &current.source {
                    CodeQueryPlanSource::Set { branches, .. } => pending.extend(branches),
                    _ => leaves.push(current.clone()),
                }
            }
            (leaves, structural)
        }
        PlanPartitioning::Prefix { cut } => {
            let mut leaves = Vec::new();
            let mut pending: Vec<_> = cut.operands(plan).iter().collect();
            while let Some(current) = pending.pop() {
                match &current.source {
                    CodeQueryPlanSource::Set {
                        op: SetOperator::Union,
                        branches,
                    } => pending.extend(branches),
                    _ => leaves.push(current.clone()),
                }
            }
            let structural = seed_languages(
                leaves
                    .first()
                    .expect("an eligible intersect has at least one seed leaf"),
            )
            .1;
            (leaves, structural)
        }
        PlanPartitioning::BySeed | PlanPartitioning::Whole(_) => {
            let structural = seed_languages(plan).1;
            (vec![plan.clone()], structural)
        }
    };
    let mut languages = Vec::new();
    let mut accepts_all_languages = false;
    for leaf in &leaves {
        let leaf_languages = seed_languages(leaf).0;
        if leaf_languages.is_empty() {
            accepts_all_languages = true;
        }
        for language in &leaf_languages {
            if !languages.contains(language) {
                languages.push(*language);
            }
        }
    }
    // The structural seed scans each provider's owned files, including adopted
    // include fragments; the other families select analyzed files by extension
    // (`seed_scan_files`). A unit enumeration must select exactly as the whole
    // execution's seed scan does (#14695).
    let mut selected = files
        .iter()
        .filter(|file| {
            accepts_all_languages
                || languages.contains(&if structural {
                    brokk_bifrost_analysis::analyzer::languages::analyzed_file_language(file)
                } else {
                    brokk_bifrost_analysis::analyzer::common::language_for_file(file)
                })
        })
        .cloned()
        .collect::<Vec<_>>();
    if structural {
        selected.sort_by(structural_seed_file_order);
    } else {
        selected.sort_by(seed_file_order);
    }
    selected
}
/// Return source-seed languages and the comparator family proved by admission.
/// Reachability sources can contain sets even when an outer union treats the
/// reachability plan as a leaf. Sinks do not enumerate this unit's sources.
fn seed_languages(plan: &CodeQueryPlan) -> (Vec<Language>, bool) {
    let mut pending = vec![plan];
    let mut languages = Vec::new();
    let mut accepts_all = false;
    let mut structural = None;
    while let Some(plan) = pending.pop() {
        let (selected, family) = match &plan.source {
            CodeQueryPlanSource::Seed(seed) => (&seed.languages[..], true),
            CodeQueryPlanSource::Occurrences(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Scopes(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Bindings(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Paths(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::GenerationSites(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::Exports(seed) => (&seed.languages[..], false),
            CodeQueryPlanSource::DependencyEvidence(_)
            | CodeQueryPlanSource::ConfigurationFacts(_) => (&[][..], false),
            CodeQueryPlanSource::Set { branches, .. } => {
                pending.extend(branches.iter().rev());
                continue;
            }
            CodeQueryPlanSource::CallReachability(relation) => {
                pending.push(&relation.sources);
                continue;
            }
            CodeQueryPlanSource::Correlate(_)
            | CodeQueryPlanSource::RequireBoth(_)
            | CodeQueryPlanSource::Join(_) => {
                unreachable!("cross-domain plans are whole and never union leaves")
            }
        };
        debug_assert!(structural.is_none_or(|known| known == family));
        structural.get_or_insert(family);
        accepts_all |= selected.is_empty();
        for language in selected {
            if !languages.contains(language) {
                languages.push(*language);
            }
        }
    }
    if accepts_all {
        languages.clear();
    }
    (languages, structural.unwrap_or(false))
}
/// Per-step counts are unknown only for an execution that stopped before it
/// counted any step, and that execution always says why. A cap check that sees
/// unknown counts without a stop would be a silent path.
#[doc(hidden)]
pub fn assert_uncounted_steps_are_incomplete(
    budgeted_work: &CodeQueryBudgetedWork,
    truncated: bool,
    diagnostics: &[CodeQueryDiagnostic],
) {
    assert!(
        budgeted_work.step_outputs.is_some()
            || !matches!(
                code_query_completion(truncated, diagnostics),
                CodeQueryCompletion::Complete | CodeQueryCompletion::ProvenSubset { .. }
            ),
        "an execution that never counted its steps carries its own incompleteness"
    );
}
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn reached_limit_counters(
    work: &CodeQueryExecutionWork,
    budgeted_work: &CodeQueryBudgetedWork,
    truncated: bool,
    item_count: usize,
    fair_share_divisor: usize,
    step_output_caps: &[Option<StepOutputCap>],
    limits: &CodeQueryExecutionLimits,
    step_pipeline_rows: usize,
    result_limit: usize,
) -> Option<MergedLimit> {
    let reached = |lane: u64, cap: usize| lane >= cap as u64;
    let physical_cap = |cap: usize| cap / fair_share_divisor;
    if truncated {
        return Some(MergedLimit::UnitTruncated);
    }
    if item_count >= result_limit {
        return Some(MergedLimit::ResultLimit);
    }
    if reached(
        budgeted_work
            .admission
            .scanned_files
            .saturating_add(budgeted_work.import_files_resolved),
        physical_cap(limits.max_scanned_files),
    ) {
        return Some(MergedLimit::ScannedFiles);
    }
    if reached(
        budgeted_work.admission.scanned_source_bytes,
        physical_cap(limits.max_scanned_source_bytes),
    ) {
        return Some(MergedLimit::ScannedSourceBytes);
    }
    if reached(
        budgeted_work.admission.call_answers,
        physical_cap(limits.max_call_answers),
    ) {
        return Some(MergedLimit::CallAnswers);
    }
    if reached(
        budgeted_work.admission.fact_nodes,
        physical_cap(limits.max_fact_nodes),
    ) {
        return Some(MergedLimit::FactNodes);
    }
    if reached(
        budgeted_work
            .admission
            .pipeline_rows
            .saturating_add(budgeted_work.provenance_steps)
            .saturating_add(budgeted_work.import_edges_resolved),
        physical_cap(limits.max_pipeline_rows),
    ) {
        return Some(MergedLimit::PipelineRows);
    }
    // Unknown per-step counts decide no cap. The execution that never counted
    // them carries its own typed incompleteness (a cancellation or an invalid
    // plan), so say so as a truncation instead of claiming no step cap was
    // reached.
    let Some(step_outputs) = &budgeted_work.step_outputs else {
        return Some(MergedLimit::UnitTruncated);
    };
    assert!(
        step_outputs.is_empty() || step_outputs.len() == step_output_caps.len(),
        "step output counters follow the executed physical plan layout"
    );
    // The executor can stop at equality, before examining another input.
    // Set plans retain the existing conservative branch-share allowance.
    if step_outputs
        .iter()
        .zip(step_output_caps)
        .any(|(&outputs, cap)| {
            cap.is_some_and(|cap| reached(outputs, cap.resolve(physical_cap(step_pipeline_rows))))
        })
    {
        return Some(MergedLimit::StepOutputs);
    }
    reached_semantic_limit(&work.semantic, &limits.semantic)
}
/// The semantic half of the merged limit check.
#[doc(hidden)]
pub fn reached_semantic_limit(
    semantic: &CodeQuerySemanticWork,
    limits: &CodeQuerySemanticLimits,
) -> Option<MergedLimit> {
    let reached = |lane: u64, cap: usize| lane >= cap as u64;
    if semantic.budget_exhausted {
        return Some(MergedLimit::SemanticBudgetExhausted);
    }
    if reached(
        semantic.unique_materialized_files,
        limits.max_materialized_files,
    ) {
        return Some(MergedLimit::SemanticMaterializedFiles);
    }
    if reached(
        semantic.resident_peaks.source_bytes as u64,
        limits.max_source_bytes,
    ) {
        return Some(MergedLimit::SemanticSourceBytes);
    }
    if reached(
        semantic.resident_retained_bytes_peak,
        limits.max_retained_bytes,
    ) {
        return Some(MergedLimit::SemanticRetainedBytes);
    }

    for dimension in CodeQuerySemanticRowLimits::ROW_DIMENSIONS {
        let cap = limits
            .rows_per_dimension
            .map_or(limits.max_rows_per_dimension, |rows| rows.get(dimension));
        if reached(semantic_row_work(semantic, dimension), cap) {
            return Some(MergedLimit::SemanticRows(dimension));
        }
    }
    None
}
/// One semantic row lane of a merged product, by the dimension it is capped
/// under.
///
/// The two byte dimensions are not row lanes: `SourceBytes` is capped by
/// `max_source_bytes` and `OwnedTextBytes` by `max_retained_bytes`, both
/// checked by name above. Independent units contribute the largest resident
/// or root-work balance, never the sum of visits across unrelated roots.
#[doc(hidden)]
pub fn semantic_row_work(work: &CodeQuerySemanticWork, dimension: SemanticBudgetDimension) -> u64 {
    work.resident_peaks.get(dimension) as u64
}
