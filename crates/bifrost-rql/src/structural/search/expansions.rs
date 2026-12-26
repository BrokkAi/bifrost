//! Graph-traversal expansion primitives for `Callers`/`Callees`,
//! `ReferencesOf`, and `UsedBy` pipeline steps -- moved verbatim out of
//! `search.rs` (#1057 follow-up split). The three entry points
//! (`call_declaration_expansions`, `inbound_reference_expansions`,
//! `scan_outbound_reference_hits`) are `pub(super)` because
//! `apply_pipeline_step` in the parent engine calls them directly.

use super::*;
use crate::analyzer::DeclarationKind;
pub(crate) use crate::structural::reference_edges::reference_hits_for_target;
use crate::structural::reference_edges::{
    EdgeIncompleteReason, reference_hit_for_target, reference_hits_from_bounded_sample,
};
use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
use brokk_bifrost_analysis::analyzer::workspace_authority::memo_attribution;
use std::borrow::Borrow;

pub use brokk_bifrost_rql_api::structural::results::{
    CallPathCoverage, CallPathEdge, CallPathEvidence, CallPathGap, CallPathLocation,
    CallPathSource, StaticCallPath, StaticCallProof,
};

#[derive(Clone)]
struct CallTraversalWork {
    unit: CodeUnit,
    depth: usize,
    path_tail: Option<usize>,
}

struct CallPathNode {
    value: DeclarationValue,
    via: CallSiteValue,
    parent: Option<usize>,
}

#[allow(clippy::too_many_arguments)]
fn finish_call_declaration_expansions(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    diagnostic_start: usize,
    declaration: &DeclarationValue,
    incoming: bool,
    declared_non_exhaustive: bool,
    omitted: usize,
    expansions: Vec<PipelineExpansion>,
    exhausted: bool,
) -> (Vec<PipelineExpansion>, bool) {
    if omitted == 0 {
        return (expansions, exhausted);
    }
    let mut traversal_diagnostics = diagnostics.split_off(diagnostic_start.min(diagnostics.len()));
    traversal_diagnostics.retain(|diagnostic| {
        diagnostic.code != CodeQueryDiagnosticCode::CallRelationTargetsAmbiguous
    });
    if declared_non_exhaustive {
        reclassify_declared_subset_omissions(&mut traversal_diagnostics);
    }
    diagnostics.extend(traversal_diagnostics);
    diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
        incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
        related: Vec::new(),
        source: None,
        code: CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
        impact: if declared_non_exhaustive {
            CodeQueryDiagnosticImpact::DeclaredNonExhaustive
        } else {
            CodeQueryDiagnosticImpact::Incomplete
        },
        branch: Vec::new(),
        language: crate::analyzer::common::language_for_file(declaration.unit.source())
            .config_label(),
        message: brokk_bifrost_core::bounded_prose!(
            "{} omitted {omitted} retained call-relation candidate{} for {} because the related declaration had no exact indexed range",
            if incoming { "callers" } else { "callees" },
            if omitted == 1 { "" } else { "s" },
            declaration.unit.fq_name()
        ),
    exhausted_roots: Vec::new(),
        withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
    }));
    // The explicit proven-subset contract declines only the exhaustive
    // negative claim caused by an unrenderable related declaration. It never
    // hides a real traversal limit, which is carried by `exhausted`.
    (expansions, exhausted || !declared_non_exhaustive)
}

fn reclassify_declared_subset_omissions(diagnostics: &mut [CodeQueryDiagnostic]) {
    for diagnostic in diagnostics {
        if diagnostic.code == CodeQueryDiagnosticCode::CallRelationCandidatesOmitted {
            diagnostic.impact = CodeQueryDiagnosticImpact::DeclaredNonExhaustive;
        }
    }
}

fn call_depth_relation_is_unknown(
    result: &CallRelationResult,
    incoming: bool,
    diagnostics: &[CodeQueryDiagnostic],
) -> bool {
    !call_relation_result_complete(result, incoming)
        || (incoming && result.caller_inventory != CallerInventoryCoverage::Complete)
        || diagnostics
            .iter()
            .any(|diagnostic| diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
}

fn proof_filter_omits_ambiguous_calls(
    result: &CallRelationResult,
    proof: Option<UsageProof>,
) -> bool {
    proof == Some(UsageProof::Proven)
        && result
            .sites
            .iter()
            .any(|site| site.proof == UsageProof::Unproven)
        && result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::TargetsAmbiguous)
}

struct CallRelationStops {
    shared_budget: bool,
    local_stop: bool,
    cancelled: bool,
    snapshot: bool,
    operational: bool,
}

impl CallRelationStops {
    fn stopped(&self) -> bool {
        self.shared_budget || self.local_stop || self.cancelled
    }

    fn observe_local_cause(&mut self, cause: DiagnosticExecutionCause) {
        self.operational = true;
        self.local_stop |= cause == DiagnosticExecutionCause::Budget;
        self.cancelled |= cause == DiagnosticExecutionCause::Cancelled;
        self.snapshot |= cause == DiagnosticExecutionCause::Snapshot;
    }
}

fn call_relation_stops(
    result: &CallRelationResult,
    diagnostics: impl IntoIterator<Item = impl Borrow<CodeQueryDiagnostic>>,
    read_gaps: &[QueryReadIncomplete],
    mut record_cause: impl FnMut(DiagnosticExecutionCause),
) -> CallRelationStops {
    let mut stops = CallRelationStops {
        shared_budget: !result.budget_refusals.is_empty(),
        local_stop: false,
        cancelled: result.cancelled,
        snapshot: false,
        operational: !result.budget_refusals.is_empty() || result.cancelled,
    };
    for diagnostic in diagnostics {
        let diagnostic = diagnostic.borrow();
        if diagnostic.impact != CodeQueryDiagnosticImpact::Incomplete {
            continue;
        }
        // Scan and relation admission refusals carry query grants. A
        // CandidateLimit can instead cap the targets of a single lookup.
        let shared_allowance = matches!(
            diagnostic.code,
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                | CodeQueryDiagnosticCode::SemanticBudgetExhausted
        ) || diagnostic
            .call_relation_facts
            .as_ref()
            .is_some_and(|facts| {
                matches!(facts.code, CallRelationDiagnosticCode::ScanGrantRefused(_))
                    || matches!(
                        facts.facts.payload,
                        brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::TooManyCandidates { .. }
                    )
            });
        for cause in diagnostic
            .incompleteness_inventory()
            .filter_map(Incompleteness::execution_cause)
        {
            if shared_allowance && cause == DiagnosticExecutionCause::Budget {
                stops.shared_budget = true;
                stops.operational = true;
            } else {
                stops.observe_local_cause(cause);
            }
            record_cause(cause);
        }
    }
    for gap in read_gaps {
        if let Some(cause) = gap.execution_cause() {
            stops.observe_local_cause(cause);
            record_cause(cause);
        } else {
            record_cause(DiagnosticExecutionCause::Provider);
        }
    }
    stops
}

pub(super) struct CallDepthProbeInput {
    enabled: bool,
    // Join operands need this even when no depth-bound probe is requested.
    pub(super) collect_filtered_uncertainty: bool,
    pub(super) filtered_uncertainty: bool,
    members: HashMap<CodeUnit, (DeclarationValue, usize)>,
    pub(super) answer: Option<units::BoundedCallAnswer>,
    pub(super) undecided: bool,
    budget_stopped: bool,
    cancelled: bool,
    operational_causes: Vec<DiagnosticExecutionCause>,
}

impl Default for CallDepthProbeInput {
    fn default() -> Self {
        Self {
            enabled: true,
            collect_filtered_uncertainty: false,
            filtered_uncertainty: false,
            members: HashMap::default(),
            answer: None,
            undecided: false,
            budget_stopped: false,
            cancelled: false,
            operational_causes: Vec::new(),
        }
    }
}

impl CallDepthProbeInput {
    pub(super) fn for_consumer(enabled: bool) -> Self {
        Self {
            enabled,
            ..Self::default()
        }
    }

    pub(super) fn record_coverage(
        &self,
        status: DepthBoundStatus,
        caller_depth: std::num::NonZeroUsize,
        evidence: &mut CallPathEvidence,
    ) {
        for cause in &self.operational_causes {
            if status == DepthBoundStatus::NotReached {
                evidence.add_caused_gap(CallPathGap::RelationIncomplete, *cause);
            } else {
                evidence.add_operational_cause(*cause);
            }
        }
        if status == DepthBoundStatus::Unknown
            && self.operational_causes.is_empty()
            && !self.budget_stopped
            && !self.cancelled
        {
            evidence.add_operational_cause(DiagnosticExecutionCause::Provider);
        }
        if self.budget_stopped {
            evidence.add_gap(CallPathGap::ExecutionBudget);
        }
        if self.cancelled {
            evidence.add_gap(CallPathGap::Cancelled);
        }
        if status != DepthBoundStatus::NotReached {
            evidence.add_depth_bound(caller_depth);
            evidence.truncated = true;
        }
    }

    fn observe_relation_stops(
        result: &CallRelationResult,
        diagnostics: impl IntoIterator<Item = impl Borrow<CodeQueryDiagnostic>>,
        read_gaps: &[QueryReadIncomplete],
        operational_causes: &mut Vec<DiagnosticExecutionCause>,
    ) -> CallRelationStops {
        call_relation_stops(result, diagnostics, read_gaps, |cause| {
            if !operational_causes.contains(&cause) {
                operational_causes.push(cause);
            }
        })
    }

    fn observe_relation(
        &mut self,
        result: &CallRelationResult,
        incoming: bool,
        proof: Option<UsageProof>,
    ) {
        if self.collect_filtered_uncertainty {
            self.filtered_uncertainty |= !call_relation_result_complete(result, incoming)
                || (proof == Some(UsageProof::Proven)
                    && result
                        .sites
                        .iter()
                        .any(|site| site.proof == UsageProof::Unproven));
        }
        if !self.enabled {
            return;
        }
        let diagnostics = result
            .diagnostics
            .iter()
            .filter(|d| d.code != CallRelationDiagnosticCode::SourceAdmissionRefused)
            .cloned()
            .map(|diagnostic| {
                super::relations::map_call_relation_diagnostic("unknown", diagnostic)
            });
        let stops =
            Self::observe_relation_stops(result, diagnostics, &[], &mut self.operational_causes);
        self.budget_stopped |= stops.shared_budget;
        self.cancelled |= stops.cancelled;
        // Any partial bounded relation can omit members before they become
        // projectable sites, even when it also retains proven edges.
        // Diagnostic emission is deduplicated across operands; membership depends
        // on the retained raw relation and this operand's proof selection.
        self.undecided |= stops.stopped()
            || call_depth_relation_is_unknown(result, incoming, &[])
            || proof_filter_omits_ambiguous_calls(result, proof);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn call_declaration_expansions(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    declaration: &DeclarationValue,
    step: &QueryStep,
    filter: &CallTraversalFilter,
    indexed: &mut IndexedDeclarations,
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_outputs: usize,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    cache_profile: &mut Option<QueryCacheProfile>,
    depth_probe: &mut CallDepthProbeInput,
    mut projection: Option<&mut super::call_reachability::CallPathProjection<'_, '_>>,
) -> (Vec<PipelineExpansion>, bool) {
    let before = *budget;
    let answer = (|| {
        let incoming = matches!(step, QueryStep::Callers(_));
        let declared_non_exhaustive = incoming
            && filter.completeness == brokk_bifrost_rql::CallTraversalCompleteness::ProvenSubset;
        let diagnostic_start = diagnostics.len();
        let mut queue = VecDeque::from([CallTraversalWork {
            unit: declaration.unit.clone(),
            depth: 0,
            path_tail: None,
        }]);
        let mut paths: Vec<CallPathNode> = Vec::new();
        let mut emitted = HashSet::default();
        let mut visited = HashSet::default();
        let is_subrange_root = projection
            .as_ref()
            .is_some_and(|projection| projection.is_subrange_root);
        if !is_subrange_root {
            visited.insert(declaration.unit.clone());
        }
        if depth_probe.enabled && !is_subrange_root {
            depth_probe
                .members
                .insert(declaration.unit.clone(), (declaration.clone(), 0));
        }
        let mut expansions = Vec::new();
        let mut exhausted = false;
        let mut omitted = 0usize;
        while let Some(work) = queue.pop_front() {
            if cancellation.is_some_and(CancellationToken::is_cancelled) {
                return finish_call_declaration_expansions(
                    diagnostics,
                    diagnostic_start,
                    declaration,
                    incoming,
                    declared_non_exhaustive,
                    omitted,
                    expansions,
                    true,
                );
            }
            let scoped_root = work.depth == 0
                && !incoming
                && projection.as_ref().is_some_and(|p| p.is_subrange_root);
            let (result, certified) = if scoped_root {
                let projection = projection.as_deref_mut().expect("scoped projection");
                if budget
                    .call_declarations
                    .saturating_add(budget.call_sites)
                    .saturating_add(budget.call_terminals)
                    >= limits.max_call_answers
                {
                    push_spent_budget_diagnostic(diagnostics, budget, limits, 5);
                    let result = CallRelationResult {
                        truncated: true,
                        ..Default::default()
                    };
                    depth_probe.observe_relation(&result, false, filter.proof);
                    projection.observe_relation(&result, false);
                    exhausted = true;
                    (result, None)
                } else {
                    let certified = projection.visit(
                        analyzer,
                        declaration,
                        &[],
                        cache,
                        budget,
                        limits,
                        cancellation,
                        diagnostics,
                    );
                    let mut sites: Vec<_> = certified
                        .values()
                        .filter(|site| site.0.callee.is_callable())
                        .map(|site| site.0.clone())
                        .collect();
                    sites.sort_by_cached_key(|site| {
                        (
                            site.callee.fq_name(),
                            site.callee.declaration_id().to_string(),
                            rel_path_string(&site.file),
                            site.range.start_byte,
                            site.range.end_byte,
                            site.callee.declaration_id().to_string(),
                        )
                    });
                    let result = super::relations::admit_call_relation(
                        CallRelationResult {
                            sites,
                            ..Default::default()
                        },
                        budget,
                        limits,
                        diagnostics,
                    );
                    depth_probe.observe_relation(&result, false, filter.proof);
                    if result.truncated || result.cancelled {
                        projection.observe_relation(&result, false);
                    }
                    exhausted |= result.truncated || result.cancelled || projection.is_truncated();
                    (result, Some(certified))
                }
            } else {
                let relation_diagnostic_start = diagnostics.len();
                // This exact call's omitted-candidate diagnostics are converted
                // below into the author's explicit declared-subset evidence.
                let subset_proof =
                    declared_non_exhaustive.then(GapCapture::declared_subset_omissions);
                let result = cached_call_relation(
                    analyzer,
                    token,
                    &work.unit,
                    incoming,
                    cache,
                    budget,
                    limits,
                    cancellation,
                    diagnostics,
                    cache_profile,
                );
                if declared_non_exhaustive {
                    reclassify_declared_subset_omissions(
                        &mut diagnostics[relation_diagnostic_start..],
                    );
                } else if filter.proof == Some(UsageProof::Proven) {
                    mark_proven_call_ambiguity_incomplete(&result, diagnostics);
                }
                drop(subset_proof);
                depth_probe.observe_relation(&result, incoming, filter.proof);
                if let Some(projection) = projection.as_deref_mut() {
                    // Read retained relation gaps on every memo hit, independently of
                    // diagnostic deduplication for an earlier source root.
                    projection.observe_relation(&result, incoming);
                }
                exhausted |= result.truncated || result.cancelled;
                let certified = if let Some(projection) = projection.as_deref_mut() {
                    let prefix = work.path_tail.map_or_else(Vec::new, |tail| {
                        parent_path_values(tail, work.depth, |id| {
                            (paths[id].via.clone(), paths[id].parent)
                        })
                    });
                    let owner_scope =
                        brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(
                            analyzer,
                        );
                    let owner = if work.depth == 0 {
                        Some(declaration.clone())
                    } else {
                        indexed.get(analyzer, &work.unit)
                    };
                    if owner.is_none() {
                        let gaps = owner_scope.captured_read_incompleteness();
                        if gaps.is_empty() {
                            projection.missing_owner();
                        }
                        for gap in gaps {
                            projection.missing_owner_cause(
                                gap.execution_cause()
                                    .unwrap_or(DiagnosticExecutionCause::Provider),
                            );
                        }
                    }
                    owner.map(|owner| {
                        projection.visit(
                            analyzer,
                            &owner,
                            &prefix,
                            cache,
                            budget,
                            limits,
                            cancellation,
                            diagnostics,
                        )
                    })
                } else {
                    None
                };
                (result, certified)
            };
            let mut sites = result
                .sites
                .into_iter()
                .filter(|site| filter.proof.is_none_or(|proof| proof == site.proof))
                .collect::<Vec<_>>();
            if projection.is_some() {
                sites.sort_by_cached_key(|site| {
                    (
                        if incoming {
                            site.caller.fq_name()
                        } else {
                            site.callee.fq_name()
                        },
                        if incoming {
                            site.caller.declaration_id().to_string()
                        } else {
                            site.callee.declaration_id().to_string()
                        },
                        rel_path_string(&site.file),
                        site.range.start_byte,
                        site.range.end_byte,
                        site.callee.declaration_id().to_string(),
                    )
                });
            }
            for site in sites {
                let certified_site = if projection.is_some() {
                    let Some(value) = certified
                        .as_ref()
                        .and_then(|sites| sites.get(&super::call_reachability::site_key(&site)))
                    else {
                        continue;
                    };
                    Some(value.clone())
                } else {
                    None
                };
                if cancellation.is_some_and(CancellationToken::is_cancelled) {
                    return finish_call_declaration_expansions(
                        diagnostics,
                        diagnostic_start,
                        declaration,
                        incoming,
                        declared_non_exhaustive,
                        omitted,
                        expansions,
                        true,
                    );
                }
                let next_unit = if incoming {
                    site.caller.clone()
                } else {
                    site.callee.clone()
                };
                if projection.is_some() && emitted.contains(&next_unit) {
                    continue;
                }
                let Some(next) = indexed.get(analyzer, &next_unit) else {
                    omitted = omitted.saturating_add(1);
                    if let Some(projection) = projection.as_deref_mut() {
                        projection.missing_target_body(&next_unit, diagnostics);
                    }
                    continue;
                };
                if !emitted.contains(&next_unit) && emitted.len() >= max_outputs {
                    return finish_call_declaration_expansions(
                        diagnostics,
                        diagnostic_start,
                        declaration,
                        incoming,
                        declared_non_exhaustive,
                        omitted,
                        expansions,
                        true,
                    );
                }
                if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    budget.pipeline_rows,
                    limits.max_pipeline_rows,
                )
                .try_allow(1)
                .is_err()
                {
                    return finish_call_declaration_expansions(
                        diagnostics,
                        diagnostic_start,
                        declaration,
                        incoming,
                        declared_non_exhaustive,
                        omitted,
                        expansions,
                        true,
                    );
                }
                let first_visit = if projection.is_some() {
                    visited.insert(next_unit.clone())
                } else {
                    match call_path_contains(
                        &paths,
                        work.path_tail,
                        &declaration.unit,
                        &next_unit,
                        &mut budget.provenance_steps,
                        limits.max_pipeline_rows,
                    ) {
                        Some(cycle) => !cycle,
                        None => {
                            return finish_call_declaration_expansions(
                                diagnostics,
                                diagnostic_start,
                                declaration,
                                incoming,
                                declared_non_exhaustive,
                                omitted,
                                expansions,
                                true,
                            );
                        }
                    }
                };
                let next_depth = work.depth + 1;
                if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
                    budget.provenance_steps.saturating_add(next_depth),
                    limits.max_pipeline_rows,
                )
                .try_allow(0)
                .is_err()
                {
                    budget.provenance_steps = limits.max_pipeline_rows;
                    return finish_call_declaration_expansions(
                        diagnostics,
                        diagnostic_start,
                        declaration,
                        incoming,
                        declared_non_exhaustive,
                        omitted,
                        expansions,
                        true,
                    );
                }
                budget.provenance_steps += next_depth;
                budget.pipeline_rows += 1;
                let call_site = certified_site.unwrap_or_else(|| {
                    let revision = presentation::indexed_caller_revision(analyzer, &site.file);
                    let mut value = CallSiteValue::new(
                        site,
                        CallBindingStatus::Unavailable,
                        None,
                        CallSiteIdentityFacts::default(),
                    );
                    value.8 = revision;
                    value
                });
                let path_tail = paths.len();
                paths.push(CallPathNode {
                    value: next.clone(),
                    via: call_site,
                    parent: work.path_tail,
                });
                expansions.push(PipelineExpansion {
                    value: PipelineValue::Declaration(next.clone()),
                    trace: call_trace_values(&paths, path_tail, next_depth),
                    call_path_evidence: None,
                    budgeted: true,
                });
                emitted.insert(next_unit.clone());
                if depth_probe.enabled {
                    depth_probe
                        .members
                        .entry(next_unit.clone())
                        .and_modify(|(_, depth)| *depth = (*depth).min(next_depth))
                        .or_insert((next, next_depth));
                }
                if first_visit && next_depth < filter.depth.get() {
                    queue.push_back(CallTraversalWork {
                        unit: next_unit,
                        depth: next_depth,
                        path_tail: Some(path_tail),
                    });
                }
            }
        }
        depth_probe.undecided |= omitted > 0;
        finish_call_declaration_expansions(
            diagnostics,
            diagnostic_start,
            declaration,
            incoming,
            declared_non_exhaustive,
            omitted,
            expansions,
            exhausted,
        )
    })();
    let charged = budget.saturating_sub(before);
    brokk_bifrost_analysis::profiling::note_with(|| {
        format!(
            "rql.call_expansion declarations={} sites={} terminals={} limit={} hit={}",
            charged.call_declarations,
            charged.call_sites,
            charged.call_terminals,
            limits.max_fact_nodes,
            budget
                .call_declarations
                .saturating_add(budget.call_sites)
                .saturating_add(budget.call_terminals)
                >= limits.max_fact_nodes,
        )
    });
    answer
}

#[cfg(test)]
thread_local! {
    static NEXT_DEPTH_PROBE_RESULT: std::cell::RefCell<Option<CallRelationResult>> =
        const { std::cell::RefCell::new(None) };
}

#[allow(clippy::too_many_arguments)]
fn cached_depth_probe_relation(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    read_scope: &brokk_bifrost_analysis::analyzer::AnalyzerQueryScope<'_>,
    unit: &CodeUnit,
    incoming: bool,
    cache: &mut CallDepthProbeCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
) -> Arc<CachedDepthProbeRelation> {
    let key = (unit.clone(), incoming);
    let entry = cache
        .relations
        .read_mut(&memo_attribution(analyzer), |entries| {
            if let Some(entry) = entries.get_mut(&key) {
                // Advisory scopes isolate completion, so memo attribution alone
                // cannot replay these gaps into a new probe attempt.
                for gap in &entry.read_gaps {
                    analyzer.record_query_incomplete(gap.clone());
                }
                for gap in read_scope.captured_read_incompleteness() {
                    if !entry.read_gaps.contains(&gap) {
                        Arc::make_mut(entry).read_gaps.push(gap);
                    }
                }
                return Arc::clone(entry);
            }
            let mut diagnostics = Vec::new();
            let result = super::relations::unadmitted_call_relation(
                analyzer,
                token,
                unit,
                incoming,
                &mut CallTraversalCache::default(),
                budget,
                limits,
                cancellation,
                &mut diagnostics,
                &mut None,
            );
            #[cfg(test)]
            let result = if let Some(result) = NEXT_DEPTH_PROBE_RESULT.take() {
                diagnostics = result
                    .diagnostics
                    .iter()
                    .cloned()
                    .map(|diagnostic| {
                        super::relations::map_call_relation_diagnostic("unknown", diagnostic)
                    })
                    .collect();
                result
            } else {
                result
            };
            let entry = Arc::new(CachedDepthProbeRelation {
                result,
                diagnostics,
                read_gaps: read_scope.captured_read_incompleteness(),
            });
            // A fair-share retry has a larger allowance. Keep partial scans,
            // snapshot errors, and execution-stopped relations out of the memo.
            let stops =
                call_relation_stops(&entry.result, &entry.diagnostics, &entry.read_gaps, |_| {});
            if !entry.result.truncated && !stops.stopped() && !stops.snapshot {
                entries.insert(key, Arc::clone(&entry));
            }
            entry
        });
    let mut admitted = (*entry).clone();
    admitted.result = super::relations::admit_call_relation(
        admitted.result,
        budget,
        limits,
        &mut admitted.diagnostics,
    );
    Arc::new(admitted)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn probe_call_depth_bound(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    step: &QueryStep,
    filter: &CallTraversalFilter,
    cache: &mut CallTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    depth_probe: &mut CallDepthProbeInput,
) -> DepthBoundStatus {
    let before = *budget;
    let mut indexed = IndexedDeclarations::default();
    let incoming = matches!(step, QueryStep::Callers(_));
    let mut frontier = depth_probe
        .members
        .iter()
        .filter_map(|(unit, (_, depth))| (*depth == filter.depth.get()).then_some(unit))
        .collect::<Vec<_>>();
    frontier.sort_unstable();
    let mut members = depth_probe
        .members
        .values()
        .map(|(declaration, depth)| units::BoundedMemberRow {
            identity: units::bounded_member_row(&declaration.unit),
            depth: *depth,
        })
        .collect::<Vec<_>>();
    members.sort_by_cached_key(|key| {
        serde_json::to_string(&key.identity).expect("member identity serializes")
    });
    let mut answer = units::BoundedCallAnswer {
        traversal: String::new(),
        members,
        frontier: Vec::new(),
        bound: filter.depth.get(),
        undecided_frontier: Vec::new(),
        membership_unknown: depth_probe.undecided,
        budget_stopped: false,
    };
    if !depth_probe.undecided {
        let probe = cache
            .depth_probe
            .get_or_insert_with(|| Box::new(CallDepthProbeCache::default()));
        let mut frontier = frontier.into_iter();
        for unit in frontier.by_ref() {
            let read_scope =
                brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::for_advisory_read(analyzer);
            // Witness enumeration uses the same metered scan lanes in both modes.
            // There is no separate witness cap and no early stop at the first hit.
            let cached = cached_depth_probe_relation(
                analyzer,
                token,
                &read_scope,
                unit,
                incoming,
                probe,
                budget,
                limits,
                cancellation,
            );
            let result = &cached.result;
            let mut diagnostics = cached.diagnostics.clone();
            if filter.proof == Some(UsageProof::Proven) {
                mark_proven_call_ambiguity_incomplete(result, &mut diagnostics);
            }
            let mut uncertain = call_depth_relation_is_unknown(result, incoming, &diagnostics)
                || proof_filter_omits_ambiguous_calls(result, filter.proof);
            let source = units::bounded_member_row(unit);
            for site in &result.sites {
                if filter.proof.is_some_and(|proof| proof != site.proof) {
                    continue;
                }
                let next = if incoming { &site.caller } else { &site.callee };
                if depth_probe.members.contains_key(next) {
                    continue;
                }
                if let Some(declaration) = indexed.get(analyzer, next) {
                    answer
                        .frontier
                        .push((source.clone(), units::bounded_member_row(&declaration.unit)));
                } else {
                    uncertain = true;
                }
            }
            let read_gaps = read_scope.captured_read_incompleteness();
            let stops = CallDepthProbeInput::observe_relation_stops(
                result,
                &cached.diagnostics,
                &read_gaps,
                &mut depth_probe.operational_causes,
            );
            depth_probe.budget_stopped |= stops.shared_budget;
            depth_probe.cancelled |= stops.cancelled;
            answer.budget_stopped |= stops.shared_budget;
            if stops.stopped()
                || stops.operational
                || read_gaps
                    .iter()
                    .any(QueryReadIncomplete::is_execution_dependent)
            {
                analyzer.mark_execution_dependent();
                analyzer.join_reuse_verdict(EXECUTION_DEPENDENT);
                cache.reuse.join_in(EXECUTION_DEPENDENT);
            }
            uncertain |= stops.stopped() || !read_gaps.is_empty();
            if uncertain {
                answer.undecided_frontier.push(source);
            }
            if stops.shared_budget || stops.cancelled {
                break;
            }
        }
        // These members were skipped after an execution stop. Reconciliation
        // may reach the stopping member earlier from a different seed.
        answer
            .undecided_frontier
            .extend(frontier.map(units::bounded_member_row));
    }
    let charged = budget.saturating_sub(before);
    brokk_bifrost_analysis::profiling::note_with(|| {
        format!(
            "rql.call_depth_probe declarations={} sites={} terminals={} limit={} hit={}",
            charged.call_declarations,
            charged.call_sites,
            charged.call_terminals,
            limits.max_fact_nodes,
            answer.budget_stopped,
        )
    });
    let status = answer.status();
    depth_probe.answer = Some(answer);
    status
}

#[cfg(test)]
mod depth_probe_tests {
    use super::*;

    fn prepare_rust_for_test(workspace: &crate::analyzer::WorkspaceAnalyzer) {
        let token = crate::cancellation::CancellationToken::new();
        let outcome = workspace
            .ensure_resolution_for_languages(&[crate::analyzer::Language::Rust], &token, &token)
            .unwrap();
        assert!(
            matches!(
                outcome,
                brokk_bifrost_analysis::analyzer::ResolutionEnsureOutcome::Ready(_)
            ),
            "{outcome:?}"
        );
    }

    #[test]
    fn join_coverage_tracks_filtered_calls_without_a_depth_probe() {
        use crate::analyzer::CodeUnitType;
        let file = ProjectFile::new(std::env::temp_dir(), "filtered-call.py");
        let caller = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "caller");
        let callee = CodeUnit::new(file.clone(), CodeUnitType::Function, "", "callee");
        let range = Range {
            start_byte: 0,
            end_byte: 1,
            start_line: 1,
            end_line: 1,
        };
        let mut relation = CallRelationResult {
            sites: vec![CallSite {
                file,
                range,
                callee_range: range,
                caller,
                callee,
                kind: CallSyntaxKind::Function,
                proof: UsageProof::Unproven,
                receiver: None,
                arguments: Vec::new(),
            }],
            ..Default::default()
        };
        let mut probe = CallDepthProbeInput::for_consumer(false);
        probe.collect_filtered_uncertainty = true;
        probe.observe_relation(&relation, false, Some(UsageProof::Proven));
        assert!(probe.filtered_uncertainty);
        relation.sites[0].proof = UsageProof::Proven;
        let mut control = CallDepthProbeInput::for_consumer(false);
        control.collect_filtered_uncertainty = true;
        control.observe_relation(&relation, false, Some(UsageProof::Proven));
        assert!(!control.filtered_uncertainty);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: depth and cached-frontier coverage lost sibling producer causes before normalization"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "fd5b25d8bb9f: intermediate budget/cancel causes did not set coverage stop flags"
    )]
    fn depth_probe_keeps_every_call_producer_cause() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete as Read;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationDiagnosticPayload as Payload, CallRelationFailure,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let relation = CallRelationResult {
            diagnostics: vec![
                CallRelationDiagnostic::analysis_failed(
                    Payload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_call_resolution_incomplete".into(),
                        },
                    },
                    "caller".into(),
                    "native_call_resolution_incomplete".into(),
                )
                .with_read_causes(
                    vec![
                        Read::ProofStopped {
                            stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget("receiver limit"),
                            scope: Read::GLOBAL_STOP,
                        },
                        Read::SemanticEvidenceUnavailable("unclassified provider gap".into()),
                        Read::Cancelled,
                    ],
                    &owner,
                ),
            ],
            ..Default::default()
        };
        let mut input = CallDepthProbeInput::default();
        input.observe_relation(&relation, false, None);
        input.operational_causes.sort_unstable();
        let mut expected = vec![
            DiagnosticExecutionCause::Cancelled,
            DiagnosticExecutionCause::Budget,
            DiagnosticExecutionCause::Provider,
        ];
        expected.sort_unstable();
        assert_eq!(input.operational_causes, expected);
        assert!(!input.budget_stopped && input.cancelled);
        // The same mixed record must survive at the exact depth bound, where
        // the frontier reads the cached diagnostics before normalization.
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, CodeUnitType, MultiAnalyzer};
        let analyzer = MultiAnalyzer::default();
        let unit = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "frontier.rs"),
            CodeUnitType::Function,
            "caller",
            "caller",
        );
        let declaration = DeclarationValue::new(
            unit.clone(),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut cache = CallTraversalCache::default();
        let mapped = super::super::relations::map_call_relation_diagnostic(
            "rust",
            relation.diagnostics[0].clone(),
        );
        cache
            .depth_probe
            .get_or_insert_with(Default::default)
            .relations
            .read_mut(&memo_attribution(&analyzer), |entries| {
                entries.insert(
                    (unit.clone(), false),
                    Arc::new(CachedDepthProbeRelation {
                        result: relation.clone(),
                        diagnostics: vec![mapped],
                        read_gaps: Vec::new(),
                    }),
                );
            });
        let scope = AnalyzerQueryScope::new(&analyzer);
        for _ in 0..2 {
            let mut frontier = CallDepthProbeInput::default();
            frontier
                .members
                .insert(unit.clone(), (declaration.clone(), filter.depth.get()));
            let status = probe_call_depth_bound(
                &analyzer,
                scope.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                None,
                &mut frontier,
            );
            assert_eq!(status, DepthBoundStatus::Unknown);
            frontier.operational_causes.sort_unstable();
            assert_eq!(
                frontier.operational_causes, expected,
                "cached frontier dropped a producer cause"
            );
            assert!(!frontier.budget_stopped && frontier.cancelled);
            let mut coverage = CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            };
            frontier.record_coverage(status, filter.depth, &mut coverage);
            assert_eq!(coverage.operational_causes, expected);
            let mut intermediate = CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            };
            input.record_coverage(status, filter.depth, &mut intermediate);
            assert_eq!(intermediate.coverage, coverage.coverage);
            assert_eq!(intermediate.operational_causes, coverage.operational_causes);
            let CallPathCoverage::Incomplete(gaps) = intermediate.coverage else {
                panic!("typed stops require incomplete coverage");
            };
            assert!(!gaps.contains(&CallPathGap::ExecutionBudget));
            assert!(gaps.contains(&CallPathGap::Cancelled));
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12472: an advisory external terminal made complete depth coverage operationally incomplete"
    )]
    fn advisory_external_leaf_keeps_depth_coverage_complete() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, CodeUnitType, MultiAnalyzer};
        let analyzer = MultiAnalyzer::default();
        let unit = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "frontier.rs"),
            CodeUnitType::Function,
            "sample",
            "frontier",
        );
        let declaration = DeclarationValue::new(
            unit.clone(),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let diagnostic = CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::ExternalBoundary,
            CallRelationDiagnosticPayload::RustExternalTerminal
                .at(unit.source(), Some(declaration.range)),
            "external terminal".into(),
        );
        let mapped =
            super::super::relations::map_call_relation_diagnostic("rust", diagnostic.clone());
        assert_eq!(mapped.impact, CodeQueryDiagnosticImpact::Advisory);
        let result = CallRelationResult {
            diagnostics: vec![diagnostic],
            ..Default::default()
        };
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut cache = CallTraversalCache::default();
        cache
            .depth_probe
            .get_or_insert_with(Default::default)
            .relations
            .read_mut(&memo_attribution(&analyzer), |entries| {
                entries.insert(
                    (unit.clone(), false),
                    Arc::new(CachedDepthProbeRelation {
                        result: result.clone(),
                        diagnostics: vec![mapped],
                        read_gaps: Vec::new(),
                    }),
                );
            });
        let scope = AnalyzerQueryScope::new(&analyzer);
        for _ in 0..2 {
            let mut input = CallDepthProbeInput::default();
            input
                .members
                .insert(unit.clone(), (declaration.clone(), filter.depth.get()));
            input.observe_relation(&result, false, None);
            let status = probe_call_depth_bound(
                &analyzer,
                scope.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                None,
                &mut input,
            );
            assert_eq!(status, DepthBoundStatus::NotReached);
            let mut evidence = CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            };
            input.record_coverage(status, filter.depth, &mut evidence);
            assert_eq!(evidence.coverage, CallPathCoverage::Complete);
            assert!(evidence.operational_causes.is_empty());
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#12410: a semantically truncated Go frontier was relabeled as a budget refusal"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "06027e7e1d56: skipped depth-frontier members reconciled as NotReached"
    )]
    fn semantic_go_frontier_truncation_is_not_a_budget_stop() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, CodeUnitType, MultiAnalyzer};

        let analyzer = MultiAnalyzer::default();
        let unit = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "frontier.go"),
            CodeUnitType::Function,
            "sample",
            "frontier",
        );
        let declaration = DeclarationValue::new(
            unit.clone(),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let later = CodeUnit::new(
            unit.source().clone(),
            CodeUnitType::Function,
            "sample",
            "later",
        );
        assert!(
            unit < later,
            "the first frontier member must stop the old loop"
        );
        let later_declaration = DeclarationValue::new(later.clone(), declaration.range);
        let scope = AnalyzerQueryScope::new(&analyzer);
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut input = CallDepthProbeInput::default();
        input
            .members
            .insert(unit.clone(), (declaration.clone(), filter.depth.get()));
        input
            .members
            .insert(later.clone(), (later_declaration, filter.depth.get()));
        // Pin the typed Go receiver omission at the cached relation boundary;
        // it is truncated without any execution allowance being refused.
        let diagnostic = CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::CandidatesOmitted,
            CallRelationDiagnosticPayload::GoExternalReceiver {
                target: "net/http.Client.Do".into(),
            },
            "Go frontier".into(),
        );
        let cached = CachedDepthProbeRelation {
            result: CallRelationResult {
                truncated: true,
                diagnostics: vec![diagnostic.clone()],
                ..Default::default()
            },
            diagnostics: vec![super::super::relations::map_call_relation_diagnostic(
                "go", diagnostic,
            )],
            read_gaps: Vec::new(),
        };
        let mut cache = CallTraversalCache::default();
        cache
            .depth_probe
            .get_or_insert_with(Default::default)
            .relations
            .read_mut(&memo_attribution(&analyzer), |entries| {
                entries.insert((unit.clone(), false), Arc::new(cached.clone()));
                entries.insert((later, false), Arc::new(cached));
            });
        let status = probe_call_depth_bound(
            &analyzer,
            scope.token(),
            &step,
            &filter,
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut input,
        );
        assert_eq!(status, DepthBoundStatus::Unknown);
        // The other seed has already accounted for the earlier frontier
        // member at a smaller depth. The later one still needs an answer.
        let mut other_seed = CallDepthProbeInput::default();
        other_seed.members.insert(unit, (declaration, 0));
        let other_status = probe_call_depth_bound(
            &analyzer,
            scope.token(),
            &step,
            &filter,
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut other_seed,
        );
        assert_eq!(other_status, DepthBoundStatus::NotReached);
        assert_eq!(
            units::reconciled_depth_status(&[
                input.answer.as_ref().unwrap().clone(),
                other_seed.answer.unwrap(),
            ]),
            Some(DepthBoundStatus::Unknown)
        );
        assert!(!input.answer.as_ref().unwrap().budget_stopped);
        assert!(!input.budget_stopped, "semantic omission spent no budget");
        let mut evidence = CallPathEvidence {
            paths: Vec::new(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        input.record_coverage(status, filter.depth, &mut evidence);
        assert_eq!(
            evidence.operational_causes,
            vec![DiagnosticExecutionCause::Provider]
        );
        assert!(!matches!(
            evidence.coverage,
            CallPathCoverage::Incomplete(ref gaps) if gaps.contains(&CallPathGap::ExecutionBudget)
        ));
        assert_eq!(
            probe_call_depth_bound(
                &analyzer,
                scope.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                None,
                &mut input
            ),
            DepthBoundStatus::Unknown
        );
        let mut replayed = CallPathEvidence {
            paths: Vec::new(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        input.record_coverage(DepthBoundStatus::Unknown, filter.depth, &mut replayed);
        assert_eq!(replayed, evidence);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "06027e7e1d56: semantic truncation stopped probing later depth-frontier declarations"
    )]
    fn semantic_truncation_preserves_a_later_frontier_witness() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn first() {}\nfn later() { leaf(); }\nfn leaf() {}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        prepare_rust_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.declarations(&project.file("src/lib.rs"));
        let unit = |name| {
            declarations
                .iter()
                .find(|unit| unit.fq_name() == name)
                .unwrap()
        };
        let first = unit("first");
        let later = unit("later");
        let leaf = unit("leaf");
        assert!(first < later);
        let scope = AnalyzerQueryScope::new(analyzer);
        let filter = CallTraversalFilter {
            proof: Some(UsageProof::Proven),
            ..Default::default()
        };
        let step = QueryStep::Callees(filter.clone());
        let probe = |frontier: &[&CodeUnit]| {
            let mut input = CallDepthProbeInput::default();
            let mut indexed = IndexedDeclarations::default();
            for unit in frontier {
                let declaration = indexed.get(analyzer, unit).unwrap();
                input
                    .members
                    .insert((*unit).clone(), (declaration, filter.depth.get()));
            }
            let mut cache = CallTraversalCache::default();
            cache
                .depth_probe
                .get_or_insert_with(Default::default)
                .relations
                .read_mut(&memo_attribution(analyzer), |entries| {
                    entries.insert(
                        (first.clone(), false),
                        Arc::new(CachedDepthProbeRelation {
                            result: CallRelationResult {
                                truncated: true,
                                ..Default::default()
                            },
                            ..Default::default()
                        }),
                    );
                });
            let status = probe_call_depth_bound(
                analyzer,
                scope.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                None,
                &mut input,
            );
            (status, input.answer.unwrap())
        };
        let (whole_status, whole) = probe(&[first, later]);
        assert_eq!(whole_status, DepthBoundStatus::Reached);
        assert_eq!(
            whole.frontier,
            vec![(
                units::bounded_member_row(later),
                units::bounded_member_row(leaf)
            )]
        );
        let (first_status, first_seed) = probe(&[first]);
        assert_eq!(first_status, DepthBoundStatus::Unknown);
        let (_, later_seed) = probe(&[later]);
        assert_eq!(
            units::reconciled_depth_status(&[first_seed, later_seed]),
            Some(whole_status)
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e0b09002ed4d: partial relations with retained edges falsely certified depth witnesses"
    )]
    fn incomplete_bounded_membership_cannot_certify_a_depth_witness() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn root() { middle(); }\nfn middle() { leaf(); }\nfn leaf() {}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        prepare_rust_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(project.root(), "src/lib.rs");
        let root = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.fq_name() == "root")
            .unwrap();
        let declaration = IndexedDeclarations::default().get(analyzer, &root).unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut cache = CallTraversalCache::default();
        let mut input = CallDepthProbeInput::default();
        let (_, exhausted) = call_declaration_expansions(
            analyzer,
            scope.token(),
            &declaration,
            &step,
            &filter,
            &mut IndexedDeclarations::default(),
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            16,
            None,
            &mut Vec::new(),
            &mut None,
            &mut input,
            None,
        );
        assert!(!exhausted);
        assert_eq!(
            probe_call_depth_bound(
                analyzer,
                scope.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                None,
                &mut input
            ),
            DepthBoundStatus::Reached
        );
        let complete = cache.outgoing.read(&memo_attribution(analyzer), |entries| {
            entries.get(&root).unwrap().clone()
        });
        for code in [
            CallRelationDiagnosticCode::CandidatesOmitted,
            CallRelationDiagnosticCode::AnalysisFailed,
        ] {
            let mut partial = complete.clone();
            assert!(
                !partial.sites.is_empty(),
                "the partial relation retains its edge"
            );
            let mut relation_diagnostic = CallRelationDiagnostic::new(code, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::Failure { reason: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationFailure::Upstream { kind: "fixture".into() } }, "bounded relation".into());
            if code == CallRelationDiagnosticCode::AnalysisFailed {
                relation_diagnostic.reason_kind = Some("fixture".into());
            }
            partial.diagnostics.push(relation_diagnostic);
            cache
                .outgoing
                .read_mut(&memo_attribution(analyzer), |entries| {
                    entries.insert(root.clone(), partial);
                });
            let mut input = CallDepthProbeInput::default();
            let (rows, _) = call_declaration_expansions(
                analyzer,
                scope.token(),
                &declaration,
                &step,
                &filter,
                &mut IndexedDeclarations::default(),
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                16,
                None,
                &mut Vec::new(),
                &mut None,
                &mut input,
                None,
            );
            assert!(!rows.is_empty(), "{code:?} must retain the bounded edge");
            assert_eq!(
                probe_call_depth_bound(
                    analyzer,
                    scope.token(),
                    &step,
                    &filter,
                    &mut cache,
                    &mut CodeQueryExecutionBudget::default(),
                    CodeQueryExecutionLimits::default(),
                    None,
                    &mut input
                ),
                DepthBoundStatus::Unknown,
                "{code:?} makes bounded membership uncertain"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "8bd7ac4470bf: omitted relation candidates falsely proved an empty depth frontier"
    )]
    fn relation_level_omission_makes_empty_frontier_unknown() {
        use crate::analyzer::CodeUnitType;
        use brokk_bifrost_analysis::analyzer::{AnalyzerQueryScope, MultiAnalyzer};

        let analyzer = MultiAnalyzer::default();
        let file = ProjectFile::new(std::env::temp_dir(), "src/lib.rs");
        let unit = CodeUnit::new(file, CodeUnitType::Function, "", "target");
        let declaration = DeclarationValue::new(
            unit.clone(),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let result = CallRelationResult {
            diagnostics: vec![CallRelationDiagnostic::new(CallRelationDiagnosticCode::CandidatesOmitted, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload::Failure { reason: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationFailure::Upstream { kind: "fixture".into() } }, "caller inventory".to_string())],
            ..CallRelationResult::default()
        };
        let mut cache = CallTraversalCache::default();
        cache
            .incoming
            .read_mut(&memo_attribution(&analyzer), |entries| {
                entries.insert(unit, result);
            });
        let filter = CallTraversalFilter {
            proof: Some(UsageProof::Proven),
            completeness: brokk_bifrost_rql::CallTraversalCompleteness::ProvenSubset,
            ..CallTraversalFilter::default()
        };
        let step = QueryStep::Callers(filter.clone());
        let scope = AnalyzerQueryScope::new(&analyzer);
        let token = scope.token();
        let mut input = CallDepthProbeInput::default();
        let (rows, exhausted) = call_declaration_expansions(
            &analyzer,
            token,
            &declaration,
            &step,
            &filter,
            &mut IndexedDeclarations::default(),
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            8,
            None,
            &mut Vec::new(),
            &mut None,
            &mut input,
            None,
        );
        assert!(rows.is_empty());
        assert!(!exhausted);
        let status = probe_call_depth_bound(
            &analyzer,
            token,
            &step,
            &filter,
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut input,
        );
        assert_eq!(status, DepthBoundStatus::Unknown);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "e0b09002ed4d: cached advisory frontier gaps disappeared on a new attempt"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12410: an advisory frontier cancellation became Content coverage"
    )]
    fn probe_gap_is_unknown_with_outer_read_receipt_and_complete_query() {
        use brokk_bifrost_analysis::analyzer::read_ledger::ReadKey;
        use brokk_bifrost_analysis::analyzer::semantic::ids::StableDigest;
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryContext, AnalyzerQueryScope, CodeUnitIndex, MultiAnalyzer,
            QueryReadIncomplete, ReadLedger,
        };
        use std::sync::atomic::{AtomicBool, Ordering};

        struct GapOnProbeAnalyzer {
            inner: MultiAnalyzer,
            armed: AtomicBool,
            key: ReadKey,
        }
        impl CodeUnitIndex for GapOnProbeAnalyzer {
            fn project(&self) -> &dyn crate::analyzer::Project {
                self.inner.project()
            }
            fn languages(&self) -> BTreeSet<Language> {
                CodeUnitIndex::languages(&self.inner)
            }
            fn all_declarations(&self) -> Box<dyn Iterator<Item = CodeUnit> + '_> {
                self.inner.all_declarations()
            }
            fn search_definitions(&self, pattern: &str, auto_quote: bool) -> BTreeSet<CodeUnit> {
                self.inner.search_definitions(pattern, auto_quote)
            }
            fn enclosing_code_unit(&self, file: &ProjectFile, range: &Range) -> Option<CodeUnit> {
                self.inner.enclosing_code_unit(file, range)
            }
            fn enclosing_code_unit_for_lines(
                &self,
                file: &ProjectFile,
                start: usize,
                end: usize,
            ) -> Option<CodeUnit> {
                self.inner.enclosing_code_unit_for_lines(file, start, end)
            }
            fn get_skeleton(&self, unit: &CodeUnit) -> Option<String> {
                self.inner.get_skeleton(unit)
            }
            fn get_skeleton_header(&self, unit: &CodeUnit) -> Option<String> {
                self.inner.get_skeleton_header(unit)
            }
            fn get_source(&self, unit: &CodeUnit, comments: bool) -> Option<String> {
                self.inner.get_source(unit, comments)
            }
            fn get_sources(&self, unit: &CodeUnit, comments: bool) -> BTreeSet<String> {
                self.inner.get_sources(unit, comments)
            }
        }
        impl IAnalyzer for GapOnProbeAnalyzer {
            brokk_bifrost_analysis::forward_query_read_ledger!();
            fn update_with_listing(
                &self,
                changed_files: &BTreeSet<ProjectFile>,
                listing: Option<&brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing>,
            ) -> Self {
                Self {
                    inner: self.inner.update_with_listing(changed_files, listing),
                    armed: AtomicBool::new(self.armed.load(Ordering::Relaxed)),
                    key: self.key.clone(),
                }
            }
            fn update_all(&self) -> Self {
                Self {
                    inner: self.inner.update_all(),
                    armed: AtomicBool::new(self.armed.load(Ordering::Relaxed)),
                    key: self.key.clone(),
                }
            }
            fn begin_query(&self, context: &Arc<AnalyzerQueryContext>) {
                self.inner.begin_query(context);
                if self.armed.swap(false, Ordering::Relaxed) {
                    self.inner.record_read(self.key.clone());
                    self.inner.record_query_incomplete(
                        QueryReadIncomplete::SemanticEvidenceUnavailable("probe provider".into()),
                    );
                }
            }
            fn end_query(&self, context: &Arc<AnalyzerQueryContext>) {
                self.inner.end_query(context);
            }
            fn is_access_expression(&self, file: &ProjectFile, start: usize, end: usize) -> bool {
                self.inner.is_access_expression(file, start, end)
            }
            fn find_nearest_declaration(
                &self,
                file: &ProjectFile,
                start: usize,
                end: usize,
                ident: &str,
            ) -> Option<crate::analyzer::DeclarationInfo> {
                self.inner.find_nearest_declaration(file, start, end, ident)
            }
        }

        let key = ReadKey::Configuration(StableDigest::sha256(b"depth frontier"));
        let analyzer = GapOnProbeAnalyzer {
            inner: MultiAnalyzer::default(),
            armed: AtomicBool::new(false),
            key: key.clone(),
        };
        let ledger = Arc::new(ReadLedger::new());
        let outer = AnalyzerQueryScope::with_read_ledger(&analyzer, Arc::clone(&ledger));
        let unit = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "frontier.rs"),
            crate::analyzer::CodeUnitType::Function,
            "",
            "frontier",
        );
        let declaration = DeclarationValue::new(
            unit.clone(),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut input = CallDepthProbeInput::default();
        input
            .members
            .insert(unit.clone(), (declaration, filter.depth.get()));
        let mut cache = CallTraversalCache::default();
        let probe = cache.depth_probe.get_or_insert_with(Default::default);
        probe
            .relations
            .read_mut(&memo_attribution(&analyzer), |entries| {
                entries.insert((unit, false), Arc::new(CachedDepthProbeRelation::default()));
            });
        // The next scope belongs to probe_call_depth_bound, not this test.
        // Its relation is complete-empty: only the advisory read gap can
        // change NotReached to Unknown.
        analyzer.armed.store(true, Ordering::Relaxed);
        let status = probe_call_depth_bound(
            &analyzer,
            outer.token(),
            &step,
            &filter,
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut input,
        );
        assert!(!analyzer.armed.load(Ordering::Relaxed));
        assert_eq!(status, DepthBoundStatus::Unknown);
        assert_eq!(input.answer.as_ref().unwrap().undecided_frontier.len(), 1);
        assert!(!input.undecided);
        let mut evidence = CallPathEvidence {
            paths: Vec::new(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        input.record_coverage(status, filter.depth, &mut evidence);
        assert_eq!(
            evidence.coverage,
            CallPathCoverage::Incomplete(vec![CallPathGap::DepthBoundReached,])
        );
        assert_eq!(
            evidence.operational_causes,
            vec![DiagnosticExecutionCause::Provider]
        );
        assert_eq!(
            probe_call_depth_bound(
                &analyzer,
                outer.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits::default(),
                None,
                &mut input,
            ),
            DepthBoundStatus::Unknown,
            "cached advisory gaps survive a new attempt"
        );
        assert_eq!(outer.read_completion(), Ok(()));
        assert!(ledger.keys().contains(&key));
        let mut replayed = CallPathEvidence {
            paths: Vec::new(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        input.record_coverage(DepthBoundStatus::Unknown, filter.depth, &mut replayed);
        assert_eq!(replayed.coverage, evidence.coverage);
    }

    fn local_budget_carrier() -> CallRelationDiagnostic {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationDiagnosticPayload, CallRelationFailure,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        CallRelationDiagnostic::analysis_failed(
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream {
                    kind: "native_call_resolution_incomplete".into(),
                },
            },
            "middle".into(),
            "native_call_resolution_incomplete".into(),
        )
        .with_read_causes(
            vec![QueryReadIncomplete::ProofStopped {
                stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Budget(
                    "receiver limit",
                ),
                scope: QueryReadIncomplete::GLOBAL_STOP,
            }],
            &owner,
        )
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "38875d4f1282: a producer-local budget failure was treated as shared exhaustion and cleared bounded rows"
    )]
    fn local_depth_probe_budget_keeps_bounded_rows_through_filter() {
        use super::super::tests::inline_project::InlineTestProject;
        use serde_json::json;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn root() { middle(); }\nfn middle() { leaf(); }\nfn leaf() {}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let query = CodeQuery::from_json(&json!({
            "languages": ["rust"],
            "match": {"kind": "function", "name": "root"},
            "steps": [
                {"op": "enclosing_decl"},
                {"op": "callees", "depth": 1},
                {"op": "filter", "where": [
                    {"field": "fq_name", "op": "eq", "value": {"string": "middle"}}
                ]}
            ]
        }))
        .unwrap();
        NEXT_DEPTH_PROBE_RESULT.set(Some(CallRelationResult {
            diagnostics: vec![local_budget_carrier()],
            ..Default::default()
        }));
        let result = execute_code_query_detailed_eager_index_in_scope(
            analyzer,
            &brokk_bifrost_flow_lib::engine::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits {
                max_scanned_files: 16,
                ..Default::default()
            },
            None,
            CodeQueryExecutionScope::whole_workspace().with_depth_bound_status(true),
        );
        assert!(NEXT_DEPTH_PROBE_RESULT.take().is_none(), "probe must run");
        assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
        let CodeQueryResultValue::Declaration { value } = &result.result.results[0].value else {
            panic!("expected a bounded declaration");
        };
        assert_eq!(value.fq_name, "middle");
        assert_eq!(
            result.result.depth_bound_status,
            Some(DepthBoundStatus::Unknown)
        );
        assert_eq!(result.result.completion(), CodeQueryCompletion::Complete);
        let [answer] = result.depth_answers.as_slice() else {
            panic!("one depth answer");
        };
        assert_eq!(answer.undecided_frontier.len(), 1);
        assert!(!answer.budget_stopped);
        assert!(
            !result.reuse.is_content(),
            "the local stop is execution-dependent"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "600795eddd22: a per-call Go candidate cap was treated as shared exhaustion"
    )]
    fn per_call_candidate_caps_keep_rows_and_later_frontier_witnesses() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload;
        use serde_json::json;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn root() { first(); middle(); }\nfn first() {}\nfn middle() { leaf(); }\nfn leaf() {}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        prepare_rust_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let declarations = analyzer.declarations(&project.file("src/lib.rs"));
        let named = |name| {
            declarations
                .iter()
                .find(|unit| unit.fq_name() == name)
                .unwrap()
        };
        let first = named("first");
        let middle = named("middle");
        let leaf = named("leaf");
        assert!(first < middle);
        let first_range = IndexedDeclarations::default()
            .get(analyzer, first)
            .unwrap()
            .range;
        let query = CodeQuery::from_json(&json!({
            "languages": ["rust"],
            "match": {"kind": "function", "name": "root"},
            "steps": [
                {"op": "enclosing_decl"},
                {"op": "callees", "depth": 1},
                {"op": "filter", "where": [
                    {"field": "fq_name", "op": "eq", "value": {"string": "middle"}}
                ]}
            ]
        }))
        .unwrap();
        for payload in [
            CallRelationDiagnosticPayload::GoCandidateBound { limit: 1 },
            CallRelationDiagnosticPayload::RustCandidateBound { limit: 1 },
            CallRelationDiagnosticPayload::NavigationTruncated {
                target: "first".into(),
            },
        ] {
            NEXT_DEPTH_PROBE_RESULT.set(Some(CallRelationResult {
                truncated: true,
                diagnostics: vec![CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::CandidateLimit,
                    payload.at(first.source(), Some(first_range)),
                    "first".into(),
                )],
                ..Default::default()
            }));
            let result = execute_code_query_detailed_eager_index_in_scope(
                analyzer,
                &brokk_bifrost_flow_lib::engine::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
                CodeQueryExecutionScope::whole_workspace().with_depth_bound_status(true),
            );
            assert!(NEXT_DEPTH_PROBE_RESULT.take().is_none());
            assert_eq!(result.result.results.len(), 1, "{:?}", result.result);
            let CodeQueryResultValue::Declaration { value } = &result.result.results[0].value
            else {
                panic!("expected a bounded declaration");
            };
            assert_eq!(value.fq_name, "middle");
            assert_eq!(result.result.completion(), CodeQueryCompletion::Complete);
            assert_eq!(
                result.result.depth_bound_status,
                Some(DepthBoundStatus::Reached)
            );
            let [answer] = result.depth_answers.as_slice() else {
                panic!("one depth answer");
            };
            assert_eq!(
                answer.undecided_frontier,
                [units::bounded_member_row(first)]
            );
            assert_eq!(
                answer.frontier,
                [(
                    units::bounded_member_row(middle),
                    units::bounded_member_row(leaf)
                )]
            );
            assert!(!answer.budget_stopped);
            assert!(!result.reuse.is_content());
        }
    }

    #[test]
    fn relation_wide_candidate_refusal_stops_the_depth_probe() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;

        let project = InlineTestProject::with_language(Language::JavaScript)
            .file(
                "calls.js",
                "function leaf() {}\nfunction middle() { leaf(); leaf(); }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        let analyzer = workspace.analyzer();
        let middle = analyzer
            .get_all_declarations()
            .into_iter()
            .find(|unit| unit.short_name() == "middle")
            .unwrap();
        let declaration = IndexedDeclarations::default()
            .get(analyzer, &middle)
            .unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut input = CallDepthProbeInput::default();
        input
            .members
            .insert(middle, (declaration, filter.depth.get()));
        let status = probe_call_depth_bound(
            analyzer,
            scope.token(),
            &step,
            &filter,
            &mut CallTraversalCache::default(),
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits {
                max_fact_nodes: 1,
                ..Default::default()
            },
            None,
            &mut input,
        );
        assert!(input.answer.as_ref().unwrap().budget_stopped);
        let mut evidence = CallPathEvidence {
            paths: Vec::new(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        input.record_coverage(status, filter.depth, &mut evidence);
        assert!(matches!(
            evidence.coverage,
            CallPathCoverage::Incomplete(gaps) if gaps.contains(&CallPathGap::ExecutionBudget)
        ));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "3b2d094964ec: a larger retry reused a budget-truncated frontier relation"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#12410: a budget-stopped depth frontier became Content coverage"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "b3a48874e93b: depth-probe memo admitted a budget-stopped relation carried in AnalysisFailed"
    )]
    fn depth_probe_retries_with_a_larger_allowance() {
        use super::super::tests::inline_project::InlineTestProject;
        use brokk_bifrost_analysis::analyzer::AnalyzerQueryScope;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "src/lib.rs",
                "fn root() { middle(); }\nfn middle() { leaf(); }\nfn leaf() {}\n",
            )
            .build();
        let workspace = project.workspace_analyzer(Default::default());
        prepare_rust_for_test(&workspace);
        let analyzer = workspace.analyzer();
        let file = ProjectFile::new(project.root(), "src/lib.rs");
        let root = analyzer
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.fq_name() == "root")
            .unwrap();
        let declaration = IndexedDeclarations::default().get(analyzer, &root).unwrap();
        let scope = AnalyzerQueryScope::new(analyzer);
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let mut cache = CallTraversalCache::default();
        let mut input = CallDepthProbeInput::default();
        let (_, exhausted) = call_declaration_expansions(
            analyzer,
            scope.token(),
            &declaration,
            &step,
            &filter,
            &mut IndexedDeclarations::default(),
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            16,
            None,
            &mut Vec::new(),
            &mut None,
            &mut input,
            None,
        );
        assert!(!exhausted);
        use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticPayload;
        let carrier = local_budget_carrier();
        let go_budget = CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::BudgetExhausted,
            CallRelationDiagnosticPayload::GoBudget {
                limit: brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::ResolutionRounds,
                work: Default::default(),
            },
            "middle".into(),
        );
        for (max_scanned_files, injected_diagnostic) in
            [(2, Some(carrier)), (2, Some(go_budget)), (0, None)]
        {
            let shared_budget = injected_diagnostic.is_none();
            let mut expected_gaps = vec![CallPathGap::DepthBoundReached];
            if shared_budget {
                expected_gaps.push(CallPathGap::ExecutionBudget);
            }

            input = CallDepthProbeInput {
                members: input.members,
                ..Default::default()
            };
            let mut cache = CallTraversalCache::default();
            NEXT_DEPTH_PROBE_RESULT.set(injected_diagnostic.map(|diagnostic| CallRelationResult {
                diagnostics: vec![diagnostic],
                ..Default::default()
            }));
            let stopped = probe_call_depth_bound(
                analyzer,
                scope.token(),
                &step,
                &filter,
                &mut cache,
                &mut CodeQueryExecutionBudget::default(),
                CodeQueryExecutionLimits {
                    max_scanned_files,
                    ..Default::default()
                },
                None,
                &mut input,
            );
            assert_eq!(stopped, DepthBoundStatus::Unknown);
            assert_eq!(input.answer.as_ref().unwrap().budget_stopped, shared_budget);
            assert_eq!(input.budget_stopped, shared_budget);
            let mut evidence = CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            };
            input.record_coverage(stopped, filter.depth, &mut evidence);
            assert_eq!(
                evidence.coverage,
                CallPathCoverage::Incomplete(expected_gaps.clone())
            );
            assert_eq!(
                evidence.operational_causes,
                vec![DiagnosticExecutionCause::Budget]
            );
            let mut retry_budget = CodeQueryExecutionBudget::default();
            assert_eq!(
                probe_call_depth_bound(
                    analyzer,
                    scope.token(),
                    &step,
                    &filter,
                    &mut cache,
                    &mut retry_budget,
                    CodeQueryExecutionLimits::default(),
                    None,
                    &mut input,
                ),
                DepthBoundStatus::Reached
            );
            assert!(
                retry_budget.call_scanned_files > 0,
                "retry must rescan the frontier"
            );
            assert!(!input.answer.as_ref().unwrap().budget_stopped);
            let mut retried = CallPathEvidence {
                paths: Vec::new(),
                coverage: CallPathCoverage::Complete,
                operational_causes: Vec::new(),
                truncated: false,
            };
            input.record_coverage(DepthBoundStatus::Reached, filter.depth, &mut retried);
            assert_eq!(
                retried.coverage,
                CallPathCoverage::Incomplete(expected_gaps)
            );
        }

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let cancelled = probe_call_depth_bound(
            analyzer,
            scope.token(),
            &step,
            &filter,
            &mut CallTraversalCache::default(),
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            Some(&cancellation),
            &mut input,
        );
        assert_eq!(cancelled, DepthBoundStatus::Unknown);
        let mut cancelled_evidence = CallPathEvidence {
            paths: Vec::new(),
            coverage: CallPathCoverage::Complete,
            operational_causes: Vec::new(),
            truncated: false,
        };
        input.record_coverage(cancelled, filter.depth, &mut cancelled_evidence);
        assert_eq!(
            cancelled_evidence.coverage,
            CallPathCoverage::Incomplete(vec![
                CallPathGap::DepthBoundReached,
                CallPathGap::ExecutionBudget,
                CallPathGap::Cancelled,
            ])
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14267: depth probes with operational Provider or Snapshot diagnostics failed to mark reuse execution-dependent or skip memoization"
    )]
    fn depth_probe_marks_operational_provider_and_snapshot_diagnostics_execution_dependent() {
        use brokk_bifrost_analysis::analyzer::usages::call_relations::{
            CallRelationDiagnosticPayload as Payload, CallRelationFailure,
        };
        use brokk_bifrost_analysis::analyzer::{
            AnalyzerQueryScope, CodeUnitType, MultiAnalyzer, QueryReadIncomplete as Read,
        };
        let owner =
            brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(1024 * 1024);
        let analyzer = MultiAnalyzer::default();
        let unit = CodeUnit::new(
            ProjectFile::new(std::env::temp_dir(), "frontier_op.rs"),
            CodeUnitType::Function,
            "caller",
            "caller",
        );
        let declaration = DeclarationValue::new(
            unit.clone(),
            Range {
                start_byte: 0,
                end_byte: 1,
                start_line: 1,
                end_line: 1,
            },
        );
        let filter = CallTraversalFilter::default();
        let step = QueryStep::Callees(filter.clone());
        let scope = AnalyzerQueryScope::new(&analyzer);

        // 1. Operational Provider diagnostic in depth probe marks reuse execution-dependent.
        let provider_relation = CallRelationResult {
            diagnostics: vec![
                CallRelationDiagnostic::analysis_failed(
                    Payload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_call_resolution_incomplete".into(),
                        },
                    },
                    "caller".into(),
                    "native_call_resolution_incomplete".into(),
                )
                .with_read_causes(
                    vec![Read::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Provider(brokk_bifrost_core::analyzer::query_read_incomplete::ProviderProofStop::ResolutionUnsupportedSemantic),
                        scope: Read::GLOBAL_STOP,
                    }],
                    &owner,
                ),
            ],
            ..Default::default()
        };
        NEXT_DEPTH_PROBE_RESULT.set(Some(provider_relation));
        let mut cache = CallTraversalCache::default();
        let mut input = CallDepthProbeInput::default();
        input
            .members
            .insert(unit.clone(), (declaration.clone(), filter.depth.get()));
        let status = probe_call_depth_bound(
            &analyzer,
            scope.token(),
            &step,
            &filter,
            &mut cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut input,
        );
        assert_eq!(status, DepthBoundStatus::Unknown);
        assert_eq!(cache.reuse, EXECUTION_DEPENDENT);

        // 2. Operational Snapshot diagnostic marks reuse execution-dependent AND is not memoized.
        let snapshot_relation = CallRelationResult {
            diagnostics: vec![
                CallRelationDiagnostic::analysis_failed(
                    Payload::Failure {
                        reason: CallRelationFailure::Upstream {
                            kind: "native_stale".into(),
                        },
                    },
                    "caller".into(),
                    "native_stale".into(),
                )
                .with_read_causes(
                    vec![Read::ProofStopped {
                        stop: brokk_bifrost_core::analyzer::query_read_incomplete::ProofStop::Snapshot("snapshot_stale"),
                        scope: Read::GLOBAL_STOP,
                    }],
                    &owner,
                ),
            ],
            ..Default::default()
        };
        NEXT_DEPTH_PROBE_RESULT.set(Some(snapshot_relation));
        let mut snap_cache = CallTraversalCache::default();
        let mut snap_input = CallDepthProbeInput::default();
        snap_input
            .members
            .insert(unit.clone(), (declaration, filter.depth.get()));
        let snap_status = probe_call_depth_bound(
            &analyzer,
            scope.token(),
            &step,
            &filter,
            &mut snap_cache,
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut snap_input,
        );
        assert_eq!(snap_status, DepthBoundStatus::Unknown);
        assert_eq!(snap_cache.reuse, EXECUTION_DEPENDENT);
        let memo_len = snap_cache
            .depth_probe
            .as_ref()
            .unwrap()
            .relations
            .read(&memo_attribution(&analyzer), |entries| entries.len());
        assert_eq!(
            memo_len, 0,
            "transient Snapshot failure must not be memoized"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "69e0507ebf4b: legacy Unknown caller inventory falsely certified bounded membership"
    )]
    fn bounded_membership_and_frontier_require_complete_caller_inventory() {
        for authority in [UsageProofAuthority::Legacy, UsageProofAuthority::Native] {
            for coverage in [
                CallerInventoryCoverage::Unknown,
                CallerInventoryCoverage::Incomplete,
                CallerInventoryCoverage::Complete,
            ] {
                let relation = CallRelationResult {
                    proof_authority: authority,
                    caller_inventory: coverage,
                    ..Default::default()
                };
                for incoming in [false, true] {
                    let expected = incoming && coverage != CallerInventoryCoverage::Complete;
                    let mut bounded = CallDepthProbeInput::default();
                    bounded.observe_relation(&relation, incoming, None);
                    assert_eq!(
                        bounded.undecided, expected,
                        "bounded: {authority:?} {coverage:?} incoming={incoming}"
                    );
                    assert_eq!(
                        call_depth_relation_is_unknown(&relation, incoming, &[]),
                        expected,
                        "frontier: {authority:?} {coverage:?} incoming={incoming}"
                    );
                }
            }
        }
    }

    #[test]
    fn incomplete_inventory_budget_and_cancellation_never_prove_absence() {
        let complete = CallRelationResult {
            caller_inventory: CallerInventoryCoverage::Complete,
            proof_authority: UsageProofAuthority::Native,
            ..CallRelationResult::default()
        };
        assert!(!call_depth_relation_is_unknown(&complete, true, &[]));
        assert!(!call_depth_relation_is_unknown(&complete, false, &[]));

        let incomplete_inventory = CallRelationResult {
            caller_inventory: CallerInventoryCoverage::Incomplete,
            ..complete.clone()
        };
        assert!(call_depth_relation_is_unknown(
            &incomplete_inventory,
            true,
            &[]
        ));
        let budget_stop = CallRelationResult {
            truncated: true,
            ..complete.clone()
        };
        assert!(call_depth_relation_is_unknown(&budget_stop, false, &[]));
        let cancelled = CallRelationResult {
            cancelled: true,
            ..complete
        };
        assert!(call_depth_relation_is_unknown(&cancelled, true, &[]));
    }
}

fn call_path_contains(
    paths: &[CallPathNode],
    mut tail: Option<usize>,
    seed: &CodeUnit,
    candidate: &CodeUnit,
    work: &mut usize,
    max_work: usize,
) -> Option<bool> {
    if seed == candidate {
        return Some(true);
    }
    while let Some(index) = tail {
        if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(*work, max_work)
            .try_allow(1)
            .is_err()
        {
            return None;
        }
        *work += 1;
        let node = &paths[index];
        if &node.value.unit == candidate {
            return Some(true);
        }
        tail = node.parent;
    }
    Some(false)
}

fn call_trace_values(
    paths: &[CallPathNode],
    tail: usize,
    depth: usize,
) -> Vec<(PipelineTraceValue, Option<PipelineVia>)> {
    super::parent_path_values(tail, depth, |index| {
        let node = &paths[index];
        (
            (
                PipelineTraceValue::Declaration(node.value.clone()),
                Some(PipelineVia::CallSite(Box::new(node.via.clone()))),
            ),
            node.parent,
        )
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn inbound_reference_expansions(
    analyzer: &dyn IAnalyzer,
    declaration: &DeclarationValue,
    step: &QueryStep,
    filter: &ReferenceTraversalFilter,
    indexed: &mut IndexedDeclarations,
    cache: &mut ReferenceTraversalCache,
    environment_cache: &mut super::environment::EnvironmentTraversalCache,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    max_hits: usize,
    cancellation: Option<&CancellationToken>,
    cache_profile: &mut Option<QueryCacheProfile>,
    mut producer_unknown: Option<&mut bool>,
) -> (Vec<PipelineExpansion>, bool) {
    let inbound = &mut cache.inbound;
    inbound.read_mut(&memo_attribution(analyzer), |inbound| {
    let scan = if let Some(scan) = inbound.get(&declaration.unit) {
        if let Some(profile) = cache_profile {
            profile.inbound_reference.record_hit(Some(scan.complete()), scan.hits.len());
        }
        scan
    } else {
        if let Some(profile) = cache_profile {
            profile.inbound_reference.record_miss();
        }
        let mut scan_diagnostics = Vec::new();
        let mut exhausted = false;
        let remaining_files = limits
            .max_scanned_files
            .saturating_sub(budget.scanned_files.saturating_add(budget.call_scanned_files));
        if remaining_files == 0 {
            push_spent_budget_diagnostic(diagnostics, budget, limits, 0);
            return (Vec::new(), true);
        }
        let remaining_source_bytes = limits
            .max_scanned_source_bytes
            .saturating_sub(budget.scanned_source_bytes.saturating_add(budget.call_scanned_source_bytes));
        if remaining_source_bytes == 0 {
            push_spent_budget_diagnostic(diagnostics, budget, limits, 1);
            return (Vec::new(), true);
        }
        let capture = GapSiteCapture::enter();
        let mut finder = UsageFinder::new().with_source_gaps_reported_by_caller();
        if let Some(cancellation) = cancellation {
            finder = finder.with_cancellation(cancellation.clone());
        }
        let mut accounting = None;
        let (query, stopped) = crate::analyzer::i_analyzer::capture_provider_stop_during(
            analyzer,
            || finder.query_with_source_budget_accounted(
                analyzer,
                std::slice::from_ref(&declaration.unit),
                MAX_SCANNED_FILES.min(remaining_files),
                max_hits.max(1),
                remaining_source_bytes,
                |raw| {
                    let mut counts = reference_scan_accounting(&raw.result);
                    let stopped = crate::analyzer::i_analyzer::provider_stop_usage_work(&declaration.unit).0;
                    if stopped != 0 {
                        assert_eq!(counts.0, 0, "a stopped graph must withhold its payload");
                        counts.0 = stopped;
                    }
                    accounting = Some(counts);
                },
            ),
        );
        let (examined_references, retained_unproven, accounting_result) =
            accounting.expect("every reference scan reports accounting");
        if stopped {
            super::fold_query_read_incompleteness_backend(
                diagnostics,
                [crate::analyzer::QueryReadIncomplete::ProviderNotPrepared],
            );
            if let Some(unknown) = producer_unknown.as_deref_mut() {
                *unknown = true;
            }
        }
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return (Vec::new(), true);
        }
        // Keep provider admission witnesses on its existing truncation code.
        // A new global ExecutionBudgetExhausted diagnostic would trigger a
        // union retry, changing query execution merely to report telemetry.
        let reference_start = *budget;
        let admission_roots = [
            query.candidate_files_budget_exhausted.then(|| {
                let limit = MAX_SCANNED_FILES.min(remaining_files);
                ("query/scanned_files", reference_start.scanned_files, limit, limit, limit)
            }),
            query.source_byte_refusal.map(|(consumed, attempted, limit)| {
                ("query/scanned_source_bytes", reference_start.scanned_source_bytes,
                    consumed, attempted, limit)
            }),
        ].into_iter().flatten().map(|(lane, prior, consumed, attempted, limit)| {
            let limit = prior.saturating_add(limit);
            let consumed = prior.saturating_add(consumed);
            let attempted = prior.saturating_add(attempted);
            CodeQueryExhaustedRoot {
                path: ".".to_string(), procedure: None, lane: lane.to_string(),
                stage: Some("reference_scan".to_string()),
                budget: Some(CodeQueryExhaustedBudget {
                    consumed, limit,
                }),
                charge: (attempted > limit).then_some(CodeQueryExhaustedCharge {
                    attempted, limit,
                }),
                feedback_iteration: None,
            }
        }).collect::<Vec<_>>();
        if charge_reference_scan(
            budget,
            limits,
            query.candidate_files.len(),
            query.scanned_source_bytes,
            examined_references,
        ) {
            push_budget_diagnostic(&mut scan_diagnostics, budget, limits, Some(&reference_start), "reference_scan");
            let diagnostic = scan_diagnostics.iter_mut().find(|diagnostic| {
                diagnostic.branch.is_empty()
                    && diagnostic.code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
            }).expect("the rejected charge recorded its diagnostic");
            extend_budget_lane_witnesses(&mut diagnostic.exhausted_roots, admission_roots);
            let scan = CachedReferenceScan {
                hits: Vec::new(),
                diagnostics: scan_diagnostics,
                gap_sites: Arc::new(capture.finish()),
                exhausted: true,
            };
            if let Some(profile) = cache_profile {
                profile.inbound_reference.record_build(Some(false));
            }
            scan.replay_diagnostics(GapSiteMemoKey::ReferenceInbound(declaration.unit.clone()), diagnostics);
            cache.reporting.inbound.insert(declaration.unit.clone());
            if !stopped {
                inbound.insert(declaration.unit.clone(), scan);
            }
            return (Vec::new(), true);
        }
        let mut hits = Vec::new();
        if query.source_bytes_truncated {
            exhausted = true;
            scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::ReferenceSourceBytesTruncated,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(declaration.unit.source())
                    .config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "references_of source-byte budget truncated candidate files for {}",
                    declaration.unit.fq_name()
                ),
                exhausted_roots: admission_roots,
                withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        } else if query.candidate_files_truncated {
            exhausted = true;
            scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::ReferenceCandidateFilesTruncated,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(declaration.unit.source())
                    .config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "references_of candidate files were truncated for {}",
                    declaration.unit.fq_name()
                ),
                exhausted_roots: admission_roots,
                withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
        if let FuzzyResult::Incomplete {
            diagnostics: reasons,
            ..
        } = if stopped { &accounting_result } else { &query.result }
        {
            let language = crate::analyzer::common::language_for_file(declaration.unit.source())
                .config_label();
            let (content_reasons, other_reasons): (Vec<_>, Vec<_>) = reasons
                .iter()
                .partition(|d| d.execution_cause.is_none());
            for reason in content_reasons {
                scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    exhausted_roots: Vec::new(),
                    code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language,
                    message: brokk_bifrost_core::bounded_prose!("{}", reason.reason),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
            if !other_reasons.is_empty() {
                scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    related: Vec::new(),
                    source: None,
                    exhausted_roots: Vec::new(),
                    code: CodeQueryDiagnosticCode::ReferenceAnalysisFailed,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language,
                    message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "references_of analysis is incomplete for {}: {other_reasons:?}",
                            declaration.unit.fq_name()
                        ),
                        format_args!(
                            "references_of analysis is incomplete for {}",
                            declaration.unit.fq_name()
                        ),
                        other_reasons.iter().copied(),
                    ),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
        }
        if !query.advisory_diagnostics.is_empty() {
            let language = crate::analyzer::common::language_for_file(declaration.unit.source())
                .config_label();
            for advisory in &query.advisory_diagnostics {
                scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Content,
                    related: Vec::new(),
                    source: None,
                    exhausted_roots: Vec::new(),
                    code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
                    impact: CodeQueryDiagnosticImpact::Advisory,
                    branch: Vec::new(),
                    language,
                    message: brokk_bifrost_core::bounded_prose!("{}", advisory.reason),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
        }
        match if stopped { accounting_result } else { query.result } {
            FuzzyResult::Success {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
            }
            | FuzzyResult::Incomplete {
                hits_by_overload,
                unproven_by_overload,
                unproven_total_by_overload,
                ..
            } => {
                hits.extend(hits_by_overload.into_values().flatten().map(|hit| {
                    reference_hit_for_target(
                        analyzer,
                        hit,
                        declaration.unit.clone(),
                        UsageProof::Proven,
                    )
                }));
                hits.extend(unproven_by_overload.into_values().flatten().map(|hit| {
                    reference_hit_for_target(
                        analyzer,
                        hit,
                        declaration.unit.clone(),
                        UsageProof::Unproven,
                    )
                }));
                let omitted = unproven_total_by_overload
                    .values()
                    .sum::<usize>()
                    .saturating_sub(if stopped { retained_unproven } else {
                        hits.iter().filter(|hit| hit.proof == UsageProof::Unproven).count()
                    });
                if omitted > 0 {
                    scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                        ambiguity_sites: Vec::new(),
                        origin_paths: DiagnosticOriginPaths::Global,
                        has_non_utf8_refusal: false,
                        refusal_sites: Default::default(),
                        undecided_call_sites: Default::default(),
                        call_relation_facts: None,
                        uses_omissions: Vec::new(),
                        incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                            brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                        ),
                        related: Vec::new(),
                        source: None,
                        code: CodeQueryDiagnosticCode::ReferenceCandidatesOmitted,
                        impact: CodeQueryDiagnosticImpact::Incomplete,
                        branch: Vec::new(),
                        language: crate::analyzer::common::language_for_file(
                            declaration.unit.source(),
                        )
                        .config_label(),
                        message: brokk_bifrost_core::bounded_prose!(
                            "references_of omitted {omitted} unproven reference candidates for {}",
                            declaration.unit.fq_name()
                        ),
                        exhausted_roots: Vec::new(),
                        withheld_rows_path: None,
                        step_index: None,
                        step_op: None,
                        no_rows_reason: None,
                        cause_codes: Vec::new(),
                    }));
                }
            }
            FuzzyResult::TooManyCallsites {
                total_callsites,
                limit,
                sample_hits,
                ..
            } => {
                hits.extend(reference_hits_from_bounded_sample(
                    analyzer,
                    sample_hits,
                    declaration.unit.clone(),
                    limit,
                ));
                exhausted = true;
                scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    ambiguity_sites: Vec::new(),
                    origin_paths: DiagnosticOriginPaths::Global,
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
                    ),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::ReferenceCallsiteLimit,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: crate::analyzer::common::language_for_file(declaration.unit.source())
                        .config_label(),
                    message: brokk_bifrost_core::bounded_prose!(
                        "references_of found {total_callsites} call sites for {}, exceeding limit {limit}",
                        declaration.unit.fq_name()
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
            FuzzyResult::Failure { reason, .. } => {
                scan_diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    ambiguity_sites: Vec::new(),
                    origin_paths: DiagnosticOriginPaths::Global,
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    related: Vec::new(),
                    source: None,
                    code: CodeQueryDiagnosticCode::ReferenceAnalysisFailed,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: crate::analyzer::common::language_for_file(declaration.unit.source())
                        .config_label(),
                    message: brokk_bifrost_core::bounded_prose!(
                        "references_of does not support {}: {reason}",
                        declaration.unit.fq_name()
                    ),
                    exhausted_roots: Vec::new(),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
        }
        let scan = CachedReferenceScan { hits, diagnostics: scan_diagnostics, gap_sites: Arc::new(capture.finish()), exhausted };
        if let Some(profile) = cache_profile {
            profile.inbound_reference.record_build(Some(scan.complete()));
        }
        if stopped {
            scan.replay_diagnostics(GapSiteMemoKey::ReferenceInbound(declaration.unit.clone()), diagnostics);
            return (Vec::new(), exhausted);
        }
        inbound.entry(declaration.unit.clone()).or_insert(scan)
    };
    if cache.reporting.inbound.insert(declaration.unit.clone()) {
        scan.replay_diagnostics(GapSiteMemoKey::ReferenceInbound(declaration.unit.clone()), diagnostics);
    }
    if let Some(unknown) = producer_unknown.as_deref_mut() {
        *unknown |= !scan.complete();
    }
    let mut exhausted = scan.exhausted;

    let mut sites = Vec::new();
    let mut unclassified = Vec::new();
    let mut omitted_enclosing_declarations = 0usize;
    let mut enclosing = filter
        .enclosing
        .as_ref()
        .map(|pattern| EnclosingPatternEvaluator::new(analyzer, pattern));
    for hit in scan.hits.iter()
        .filter(|hit| reference_hit_matches(hit, filter, &mut unclassified, producer_unknown.as_deref_mut()))
    {
        if let Some(enclosing) = enclosing.as_mut() {
            let site = format!(
                "{}:{}@{}",
                crate::path_utils::workspace_relative_slash_path(hit.file.rel_path()),
                hit.range.start_line,
                hit.range.start_byte
            );
            if !enclosing.keeps(
                environment_cache,
                Some(&hit.enclosing_unit),
                site,
                budget,
                limits,
                cancellation,
                diagnostics,
            ) {
                continue;
            }
        }
        let (site, enclosing_projection_omitted) =
            reference_site_value(analyzer, hit, declaration.clone(), indexed, None);
        omitted_enclosing_declarations = omitted_enclosing_declarations
            .saturating_add(usize::from(enclosing_projection_omitted));
        sites.push(site);
    }
    report_unclassified_reference_kinds(
        &filter.reference_kinds,
        unclassified,
        crate::analyzer::common::language_for_file(declaration.unit.source()),
        diagnostics,
    );
    if let Some(enclosing) = enclosing {
        enclosing.finish(
            crate::analyzer::common::language_for_file(declaration.unit.source()),
            diagnostics,
        );
    }
    if omitted_enclosing_declarations > 0 {
        exhausted = true;
        diagnostics.retain(|diagnostic| {
            diagnostic.code != CodeQueryDiagnosticCode::ReferenceTargetsAmbiguous
        });
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::ReferenceCandidatesOmitted,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: crate::analyzer::common::language_for_file(declaration.unit.source())
                .config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "{} could not project the exact enclosing declaration for {omitted_enclosing_declarations} retained reference candidate{} of {}",
                step.label(),
                if omitted_enclosing_declarations == 1 {
                    ""
                } else {
                    "s"
                },
                declaration.unit.fq_name()
            ),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
    sort_reference_sites(&mut sites);
    sites.dedup();
    let expansions = sites
        .into_iter()
        .filter_map(|site| match step {
            QueryStep::ReferencesOf(_) => {
                Some(pipeline_expansion(PipelineValue::ReferenceSite(Box::new(site))))
            }
            QueryStep::UsedBy(_) => site
                .enclosing
                .clone()
                .map(|enclosing| reference_expansion(PipelineValue::Declaration(enclosing), site)),
            _ => unreachable!("inbound helper is only used by inbound reference steps"),
        })
        .collect::<Vec<_>>();
    (expansions, exhausted)
    })
}

// Keep only accounting and diagnostic shape: no stopped hit or candidate can
// escape the callback, while every normal refusal keeps its original variant.
fn reference_scan_accounting(result: &FuzzyResult) -> (usize, usize, FuzzyResult) {
    let examined = fuzzy_result_examination_count(result);
    let retained_unproven = match result {
        FuzzyResult::Success {
            unproven_by_overload,
            ..
        }
        | FuzzyResult::Incomplete {
            unproven_by_overload,
            ..
        } => unproven_by_overload.values().map(BTreeSet::len).sum(),
        _ => 0,
    };
    let shape = match result {
        FuzzyResult::Success {
            unproven_total_by_overload,
            ..
        } => FuzzyResult::Success {
            hits_by_overload: Default::default(),
            unproven_by_overload: Default::default(),
            unproven_total_by_overload: unproven_total_by_overload.clone(),
        },
        FuzzyResult::Incomplete {
            unproven_total_by_overload,
            diagnostics,
            ..
        } => FuzzyResult::Incomplete {
            hits_by_overload: Default::default(),
            unproven_by_overload: Default::default(),
            unproven_total_by_overload: unproven_total_by_overload.clone(),
            diagnostics: diagnostics.clone(),
        },
        FuzzyResult::TooManyCallsites {
            short_name,
            total_callsites,
            limit,
            ..
        } => FuzzyResult::TooManyCallsites {
            short_name: short_name.clone(),
            total_callsites: *total_callsites,
            limit: *limit,
            sample_hits: Default::default(),
        },
        FuzzyResult::Failure {
            fq_name,
            reason_kind,
            reason,
        } => FuzzyResult::Failure {
            fq_name: fq_name.clone(),
            reason_kind: reason_kind.clone(),
            reason: reason.clone(),
        },
    };
    (examined, retained_unproven, shape)
}

fn fuzzy_result_examination_count(result: &FuzzyResult) -> usize {
    match result {
        FuzzyResult::Success {
            hits_by_overload,
            unproven_total_by_overload,
            ..
        }
        | FuzzyResult::Incomplete {
            hits_by_overload,
            unproven_total_by_overload,
            ..
        } => {
            hits_by_overload.values().map(BTreeSet::len).sum::<usize>()
                + unproven_total_by_overload.values().sum::<usize>()
        }
        FuzzyResult::TooManyCallsites {
            total_callsites, ..
        } => *total_callsites,
        FuzzyResult::Failure { .. } => 0,
    }
}

#[derive(Default)]
struct OutboundReferenceSiteExpectation {
    targets: BTreeSet<CodeUnit>,
    ambiguous: bool,
}

pub(super) struct OutboundLookupCandidates {
    by_target: BTreeMap<CodeUnit, BTreeSet<(usize, usize)>>,
    sites: BTreeMap<(usize, usize), OutboundReferenceSiteExpectation>,
    pub(super) ambiguous_sites: usize,
    pub(super) ambiguous_candidates_complete: bool,
    pub(super) omitted_sites: usize,
    pub(super) omissions: BTreeMap<CodeQueryDiagnosticCode, Vec<UsesOmissionSite>>,
    /// Sites that are neither a `uses` target nor an omission, with the
    /// typed reason that proves it.
    pub(super) skipped: Vec<OutboundSkippedSite>,
}

/// A lookup site the outbound scan drops without a target or an omission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OutboundSkippedSite {
    pub(super) range: Option<(usize, usize)>,
    pub(super) reason: OutboundSkipReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutboundSkipReason {
    /// The selected producer certified that the range is not a reference.
    NotAReference,
    /// The reference resolved, with complete evidence, to a parameter or
    /// local that the reference's own declaration introduces. The binding has
    /// no `CodeUnit`, so it is not a `uses` target, and nothing is missing.
    OwnLexicalBinding(DeclarationKind),
}

/// Whether a lexical binding of this kind is a parameter or local: a value
/// binding that its declaration introduces for its own body, which stands for
/// no other declaration. The match is exhaustive so that a new kind needs a
/// decision here.
fn is_parameter_or_local(kind: DeclarationKind) -> bool {
    match kind {
        DeclarationKind::Parameter
        | DeclarationKind::ReceiverParameter
        | DeclarationKind::LambdaParameter
        | DeclarationKind::CatchParameter
        | DeclarationKind::LocalVariable
        | DeclarationKind::EnhancedForVariable
        | DeclarationKind::PatternVariable
        | DeclarationKind::ResourceVariable => true,
        // An import alias stands for the imported declaration, which is the
        // real target, and a field belongs to its type, not to the reference's
        // declaration. Type parameters, labels and block-local items and types
        // are not value bindings; they keep their omission.
        DeclarationKind::ImportAlias
        | DeclarationKind::Field
        | DeclarationKind::TypeParameter
        | DeclarationKind::StatementLabel
        | DeclarationKind::BlockLocalItem
        | DeclarationKind::BlockLocalType => false,
    }
}

/// The kind of the parameter or local that `outcome` resolved to, when the
/// declaration that contains the reference also declares that binding.
///
/// `owner_of` returns the innermost declaration enclosing a range of `file`
/// (`CodeUnitIndex::enclosing_code_unit` in production). Ownership compares
/// the reference with its binding, never with a queried declaration, because
/// the outbound scan runs once per file and its cached result serves every
/// declaration of that file. A reference only reaches `uses` of its own
/// enclosing declaration (`outbound_reference_expansions` keeps hits whose
/// `enclosing_unit` is the input), so a binding of that same declaration is
/// internal to every query that can see the site. A lambda or other construct
/// without its own `CodeUnit` belongs to its enclosing declaration; a nested
/// declaration that reads an outer binding (a captured outer local) has a
/// different owner and keeps its omission.
///
/// Everything else keeps its omission: a status other than `Resolved`
/// (ambiguous or incomplete lexical resolution), evidence that reports any gap
/// (an incomplete completion, a recorded reason, or a snapshot stop), a
/// binding defined in another file (a macro binding records its defining
/// file), a kind that is not a parameter or local, and a reference at file
/// scope, which has no owning declaration.
fn own_lexical_binding_kind(
    outcome: &DefinitionLookupOutcome,
    file: &ProjectFile,
    owner_of: &mut impl FnMut(&Range) -> Option<CodeUnit>,
) -> Option<DeclarationKind> {
    if outcome.status != DefinitionLookupStatus::Resolved
        || !outcome.definitions.is_empty()
        || !outcome.modeled_definitions.is_empty()
    {
        return None;
    }
    // `OwnLexicalBinding` certifies a resolution with complete evidence: an
    // outcome that records any gap keeps its omission. Rust supplies
    // `Some` evidence with a complete, empty receipt for most own bindings,
    // so presence alone must not reject a site.
    if let Some(evidence) = &outcome.incomplete_evidence
        && (evidence.completion != crate::analyzer::resolution::ResolutionCompletion::Complete
            || !evidence.reasons.is_empty()
            || !evidence.snapshot_stops.is_empty())
    {
        return None;
    }
    let reference = outcome.reference.as_ref()?;
    let lexical = outcome.lexical_definition.as_ref()?;
    if !is_parameter_or_local(lexical.kind)
        || lexical
            .source_file
            .as_ref()
            .is_some_and(|source| source != file)
    {
        return None;
    }
    let owner = owner_of(&reference.range).filter(|owner| !owner.is_file_scope())?;
    (owner_of(&lexical.name_range).as_ref() == Some(&owner)).then_some(lexical.kind)
}

pub(super) fn group_outbound_lookup_candidates(
    outcomes: Vec<DefinitionLookupOutcome>,
    file: &ProjectFile,
    mut owner_of: impl FnMut(&Range) -> Option<CodeUnit>,
) -> OutboundLookupCandidates {
    let mut grouped = OutboundLookupCandidates {
        by_target: BTreeMap::new(),
        sites: BTreeMap::new(),
        ambiguous_sites: 0,
        ambiguous_candidates_complete: true,
        omitted_sites: 0,
        omissions: BTreeMap::new(),
        skipped: Vec::new(),
    };

    for outcome in outcomes {
        let range = outcome
            .reference
            .as_ref()
            .map(|r| (r.focus_start_byte, r.focus_end_byte));
        let skip = if outcome.status == DefinitionLookupStatus::NotAReference {
            Some(OutboundSkipReason::NotAReference)
        } else {
            own_lexical_binding_kind(&outcome, file, &mut owner_of)
                .map(OutboundSkipReason::OwnLexicalBinding)
        };
        if let Some(reason) = skip {
            grouped.skipped.push(OutboundSkippedSite { range, reason });
            continue;
        }
        let omission = match outcome.status {
            DefinitionLookupStatus::NotAReference => {
                unreachable!("a certified non-reference is skipped above")
            }
            DefinitionLookupStatus::Cancelled => Some((
                CodeQueryDiagnosticCode::Cancelled,
                UsesOmissionEvidence::Unresolved {
                    status: outcome.status,
                },
            )),
            DefinitionLookupStatus::ExceededBudget(_) => Some((
                CodeQueryDiagnosticCode::UsesCandidateLimit,
                UsesOmissionEvidence::Unresolved {
                    status: outcome.status,
                },
            )),
            DefinitionLookupStatus::Unavailable => Some((
                CodeQueryDiagnosticCode::UsesCandidateUnavailable,
                UsesOmissionEvidence::Unavailable {
                    inventory_evidence: outcome.inventory_evidence.clone(),
                },
            )),
            DefinitionLookupStatus::Incomplete => Some((
                CodeQueryDiagnosticCode::UsesCandidateIncomplete,
                UsesOmissionEvidence::Incomplete {
                    evidence: outcome.incomplete_evidence.clone(),
                },
            )),
            DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous => None,
            status => Some((
                CodeQueryDiagnosticCode::UsesCandidateUnresolved,
                UsesOmissionEvidence::Unresolved { status },
            )),
        };
        if let Some((code, evidence)) = omission {
            grouped
                .omissions
                .entry(code)
                .or_default()
                .push(UsesOmissionSite { range, evidence });
            grouped.omitted_sites += 1;
            continue;
        }
        let ambiguous = outcome.status == DefinitionLookupStatus::Ambiguous;
        match outcome.status {
            DefinitionLookupStatus::Resolved | DefinitionLookupStatus::Ambiguous => {}
            _ => {
                grouped.omitted_sites = grouped.omitted_sites.saturating_add(1);
                continue;
            }
        }
        if ambiguous {
            grouped.ambiguous_sites = grouped.ambiguous_sites.saturating_add(1);
        }
        let Some(reference) = outcome.reference else {
            grouped
                .omissions
                .entry(CodeQueryDiagnosticCode::UsesReferenceProjectionMissing)
                .or_default()
                .push(UsesOmissionSite {
                    range,
                    evidence: UsesOmissionEvidence::ReferenceProjectionMissing,
                });
            grouped.omitted_sites = grouped.omitted_sites.saturating_add(1);
            grouped.ambiguous_candidates_complete &= !ambiguous;
            continue;
        };
        if outcome.definitions.is_empty() {
            grouped
                .omissions
                .entry(CodeQueryDiagnosticCode::UsesDefinitionProjectionMissing)
                .or_default()
                .push(UsesOmissionSite {
                    range,
                    evidence: UsesOmissionEvidence::DefinitionProjectionMissing,
                });
            grouped.omitted_sites = grouped.omitted_sites.saturating_add(1);
            grouped.ambiguous_candidates_complete &= !ambiguous;
            continue;
        }

        let range = (reference.focus_start_byte, reference.focus_end_byte);
        let site = grouped.sites.entry(range).or_default();
        site.ambiguous |= ambiguous;
        for resolved in outcome.definitions {
            site.targets.insert(resolved.clone());
            grouped.by_target.entry(resolved).or_default().insert(range);
        }
    }
    grouped
}

pub(super) fn append_outbound_lookup_diagnostics(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    language: Language,
    file: &ProjectFile,
    ambiguous_sites: usize,
    ambiguous_candidates_complete: bool,
    omissions: BTreeMap<CodeQueryDiagnosticCode, Vec<UsesOmissionSite>>,
) {
    if ambiguous_sites > 0 && ambiguous_candidates_complete {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Content,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UsesTargetsAmbiguous,
            impact: CodeQueryDiagnosticImpact::Advisory,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "uses emitted {ambiguous_sites} ambiguous reference site{} in {} as unproven",
                if ambiguous_sites == 1 { "" } else { "s" },
                rel_path_string(file)
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
    for (code, uses_omissions) in omissions {
        let omitted = uses_omissions.len();
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions,
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(code.inherent_execution_cause().unwrap_or(brokk_bifrost_rql::DiagnosticExecutionCause::Provider)),
            related: Vec::new(),
            source: None,
            code,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "uses omitted {omitted} candidate reference site{} in {} because the structured usage analyzer did not confirm every exact edge",
                if omitted == 1 { "" } else { "s" },
                rel_path_string(file)
            ),
        exhausted_roots: Vec::new(),
            withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
        }));
    }
}

pub(super) fn scan_outbound_reference_hits(
    analyzer: &dyn IAnalyzer,
    file: &ProjectFile,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    max_step_outputs: usize,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
) -> (Vec<ReferenceHit>, bool) {
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return (Vec::new(), true);
    }
    let language = crate::analyzer::common::language_for_file(file);
    let Some(source) = analyzer.indexed_source(file) else {
        GapCapture::record_gap_site(
            CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable,
            WorkspaceRelativePath::try_from_path(file.rel_path())
                .ok()
                .and_then(|path| {
                    GapSite::site(path, None, "Indexed source snapshot is unavailable")
                }),
        );
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=provider:indexed_source",
                file!(),
                line!()
            )
        });
        // The execution-state diagnostic this pushes carries the dependence into
        // the query's reuse verdict.
        analyzer.mark_execution_dependent();
        diagnostics.push(super::QueryExecutionState::diagnostic(
            analyzer,
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: vec![UsesOmissionSite {
                    range: None,
                    evidence: UsesOmissionEvidence::IndexedSourceUnavailable,
                }],
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                ),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::UsesIndexedSourceUnavailable,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "uses could not inspect {} because its indexed source snapshot was unavailable",
                    rel_path_string(file)
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            Some(DerivationExecutionCause::Provider),
        ));
        return (Vec::new(), true);
    };
    let remaining_source_bytes = limits.max_scanned_source_bytes.saturating_sub(
        budget
            .scanned_source_bytes
            .saturating_add(budget.call_scanned_source_bytes),
    );
    if brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
        budget
            .scanned_files
            .saturating_add(budget.call_scanned_files),
        limits.max_scanned_files,
    )
    .try_allow(1)
    .is_err()
        || brokk_bifrost_core::analyzer::work_budget::LimitedCounter::from_usage(
            0,
            remaining_source_bytes,
        )
        .try_allow(source.len())
        .is_err()
    {
        let mut attempted = *budget;
        attempted.scanned_files = attempted.scanned_files.saturating_add(1);
        attempted.scanned_source_bytes =
            attempted.scanned_source_bytes.saturating_add(source.len());
        push_budget_diagnostic(
            diagnostics,
            &attempted,
            limits,
            Some(budget),
            "call_source_admission",
        );
        return (Vec::new(), true);
    }
    budget.scanned_files += 1;
    budget.scanned_source_bytes += source.len();
    let source = Arc::<str>::from(source);
    let parsed = crate::analyzer::usages::get_definition::parse_tree_for_language_outcome(
        file, language, &source,
    );
    let incompleteness = match &parsed {
        Err(cause) => Incompleteness::Operational(*cause),
        Ok(_) => Incompleteness::Content,
    };
    let Ok(Some(tree)) = parsed else {
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness,
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UsesParserUnsupported,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "uses does not support parsing {}",
                rel_path_string(file)
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
        return (Vec::new(), false);
    };
    const MAX_OUTBOUND_SITES_PER_FILE: usize = 50_000;
    let remaining_reference_budget = limits
        .max_fact_nodes
        .saturating_sub(budget.fact_nodes.saturating_add(budget.examined_references));
    if remaining_reference_budget == 0 {
        push_spent_budget_diagnostic(diagnostics, budget, limits, 2);
        return (Vec::new(), true);
    }
    let retained_work_budget = max_step_outputs.saturating_mul(64).max(256);
    let candidate_limit = MAX_OUTBOUND_SITES_PER_FILE
        .min(remaining_reference_budget)
        .min(retained_work_budget);
    let candidate_ranges = match cancellation {
        Some(cancellation) => reference_candidate_ranges_cancellable(
            tree.root_node(),
            language,
            candidate_limit,
            &|| cancellation.is_cancelled(),
        ),
        None => Some(reference_candidate_ranges(
            tree.root_node(),
            language,
            candidate_limit,
        )),
    };
    let Some(candidate_ranges) = candidate_ranges else {
        return (Vec::new(), true);
    };
    let (ranges, mut exhausted) = match candidate_ranges {
        ReferenceCandidateRanges::Complete(ranges) => (ranges, false),
        ReferenceCandidateRanges::LimitExceeded { ranges, .. } => (ranges, true),
    };
    budget.examined_references = budget.examined_references.saturating_add(ranges.len());
    if exhausted {
        if candidate_limit == remaining_reference_budget {
            push_spent_budget_diagnostic(diagnostics, budget, limits, 2);
        } else {
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::UsesCandidateLimit,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "uses returned a bounded partial scan of {} after reaching the structured reference-candidate limit of {candidate_limit}",
                    rel_path_string(file)
                ),
            exhausted_roots: Vec::new(),
                withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
    }
    if candidate_limit == 0 {
        exhausted = true;
        diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
            origin_paths: DiagnosticOriginPaths::Global,
            ambiguity_sites: Vec::new(),
            has_non_utf8_refusal: false,
            refusal_sites: Default::default(),
            undecided_call_sites: Default::default(),
            call_relation_facts: None,
            uses_omissions: Vec::new(),
            incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
            ),
            related: Vec::new(),
            source: None,
            code: CodeQueryDiagnosticCode::UsesCandidateLimit,
            impact: CodeQueryDiagnosticImpact::Incomplete,
            branch: Vec::new(),
            language: language.config_label(),
            message: brokk_bifrost_core::bounded_prose!(
                "uses has no reference-candidate capacity for {}",
                rel_path_string(file)
            ),
            exhausted_roots: Vec::new(),
            withheld_rows_path: None,
            step_index: None,
            step_op: None,
            no_rows_reason: None,
            cause_codes: Vec::new(),
        }));
    }
    let requests = ranges
        .into_iter()
        .map(|range| DefinitionLookupRequest {
            file: file.clone(),
            line: None,
            column: None,
            start_byte: Some(range.start_byte),
            end_byte: Some(range.end_byte),
        })
        .collect();
    let outcomes = match cancellation {
        Some(cancellation) => resolve_definition_batch_with_source_and_cancellation(
            analyzer,
            requests,
            file.clone(),
            Arc::clone(&source),
            cancellation,
        ),
        None => resolve_definition_batch_with_source(
            analyzer,
            requests,
            file.clone(),
            Arc::clone(&source),
        ),
    };
    if cancellation.is_some_and(CancellationToken::is_cancelled) {
        return (Vec::new(), true);
    }
    let grouped = group_outbound_lookup_candidates(outcomes, file, |range| {
        analyzer.enclosing_code_unit(file, range)
    });
    let mut retained_candidates = BTreeSet::new();

    let mut candidate_files = HashSet::default();
    candidate_files.insert(file.clone());
    let provider = ExplicitCandidateProvider::new(Arc::new(candidate_files));
    let mut hits = Vec::new();
    let mut truncated_targets = BTreeSet::new();
    for (target, candidate_ranges) in &grouped.by_target {
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return (Vec::new(), true);
        }
        let mut finder = UsageFinder::new().with_source_gaps_reported_by_caller();
        if let Some(cancellation) = cancellation {
            finder = finder.with_cancellation(cancellation.clone());
        }
        let result = finder.query_with_provider(
            analyzer,
            std::slice::from_ref(target),
            Some(&provider),
            1,
            candidate_ranges.len().max(1),
        );
        if cancellation.is_some_and(CancellationToken::is_cancelled) {
            return (Vec::new(), true);
        }
        if let FuzzyResult::Incomplete {
            diagnostics: reasons,
            ..
        } = &result.result
        {
            // Only an unowned reverse caller is content here. Treating an
            // inactive cfg target as content too is #19172 PR-A2.
            let (content_reasons, other_reasons): (Vec<_>, Vec<_>) =
                reasons.iter().partition(|reason| {
                    reason.reason_kind == EdgeIncompleteReason::RustUnownedReverseCaller.label()
                });
            for reason in content_reasons {
                diagnostics.push(incomplete_diagnostic(
                    CodeQueryDiagnosticCode::SemanticResultsOmitted,
                    Incompleteness::Content,
                    language.config_label(),
                    brokk_bifrost_core::bounded_output::BoundedProse::format(format_args!(
                        "{}",
                        reason.reason
                    )),
                    Vec::new(),
                ));
            }
            if !other_reasons.is_empty() || reasons.is_empty() {
                diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                    origin_paths: DiagnosticOriginPaths::Global,
                    ambiguity_sites: Vec::new(),
                    has_non_utf8_refusal: false,
                    refusal_sites: Default::default(),
                    undecided_call_sites: Default::default(),
                    call_relation_facts: None,
                    uses_omissions: Vec::new(),
                    incompleteness: brokk_bifrost_rql::Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    related: Vec::new(),
                    source: None,
                    exhausted_roots: Vec::new(),
                    code: CodeQueryDiagnosticCode::ReferenceAnalysisFailed,
                    impact: CodeQueryDiagnosticImpact::Incomplete,
                    branch: Vec::new(),
                    language: language.config_label(),
                    message: brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "uses analysis is incomplete for {}: {other_reasons:?}",
                            target.fq_name()
                        ),
                        format_args!("uses analysis is incomplete for {}", target.fq_name()),
                        other_reasons.iter(),
                    ),
                    withheld_rows_path: None,
                    step_index: None,
                    step_op: None,
                    no_rows_reason: None,
                    cause_codes: Vec::new(),
                }));
            }
        }
        let (target_hits, target_truncated) =
            reference_hits_for_target(analyzer, result.result, target);
        if target_truncated {
            exhausted = true;
            truncated_targets.insert(target.clone());
            diagnostics.push(CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: DiagnosticOriginPaths::Global,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: brokk_bifrost_rql::Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                related: Vec::new(),
                source: None,
                code: CodeQueryDiagnosticCode::UsesCandidateLimit,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: language.config_label(),
                message: brokk_bifrost_core::bounded_prose!(
                    "uses retained a bounded positive reference sample for {} after the usage analyzer reached its candidate limit",
                    target.fq_name()
                ),
                exhausted_roots: Vec::new(),
                withheld_rows_path: None,
 step_index: None, step_op: None, no_rows_reason: None, cause_codes: Vec::new(),
            }));
        }
        for hit in target_hits {
            let range = (hit.range.start_byte, hit.range.end_byte);
            if hit.file == *file && candidate_ranges.contains(&range) {
                retained_candidates.insert((target.clone(), range));
                hits.push(hit);
            }
        }
    }

    let mut omissions = grouped.omissions;
    let mut ambiguous_candidates_complete = grouped.ambiguous_candidates_complete;
    for (range, expectation) in &grouped.sites {
        let fully_retained = expectation
            .targets
            .iter()
            .all(|target| retained_candidates.contains(&(target.clone(), *range)));
        if !fully_retained {
            for target in &expectation.targets {
                if !retained_candidates.contains(&(target.clone(), *range))
                    && !truncated_targets.contains(target)
                {
                    omissions
                        .entry(CodeQueryDiagnosticCode::UsesInverseUnconfirmed)
                        .or_default()
                        .push(UsesOmissionSite {
                            range: Some(*range),
                            evidence: UsesOmissionEvidence::InverseUnconfirmed {
                                target: target.clone(),
                                range: *range,
                            },
                        });
                }
            }
            if expectation.ambiguous {
                ambiguous_candidates_complete = false;
            }
        }
    }
    append_outbound_lookup_diagnostics(
        diagnostics,
        language,
        file,
        grouped.ambiguous_sites,
        ambiguous_candidates_complete,
        omissions,
    );
    (hits, exhausted)
}
