//! Selected native Rust incoming and outgoing call relation authority.
//!
//! Canonical inverse rows supply identity and proof, while structural facts
//! supply the exact call expression and its ranges.
//! Projection must run inside the selected operation's callback; only its
//! final Ready outcome authorizes publishing the projected result.
//!
//! Rich projection requests aggregate call evidence by retained SemanticId
//! within the same reverse operation. The binding-only fixture remains useful
//! for checking that call syntax never changes ordinary reference proofs.

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationCanonicalTarget, CallRelationCompletion, CallRelationReceiverDisposition,
    call_relation_diagnostic_semantics,
};

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationDiagnosticPayload, CallRelationFailure, LocatedCallRelationDiagnostic,
};

use crate::analyzer::rust::RustAnalyzer;

use crate::analyzer::rust::selected_reverse::RustSelectedReverseOutcome;

use crate::analyzer::rust::selected_reverse::with_rust_selected_reverse_queries;

use brokk_bifrost_core::cancellation::CancellationToken;

use brokk_bifrost_core::analyzer::model::CodeUnit;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeCompleteness;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeDerivationResult;

use brokk_bifrost_analysis::analyzer::structural::reference_edges::EdgeIncompleteReason;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLanguageRequest;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallDispatchLookup;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnostic;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationDiagnosticCode;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits;

use brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationProvider;
use brokk_bifrost_analysis::analyzer::usages::native_incoming::{
    IncomingCallProjection, IncomingFile, IncomingFileBudget, IncomingProjectionIssue,
    finish_incoming_sites, project_selected_incoming,
};

use brokk_bifrost_analysis::analyzer::usages::call_relations::{
    CallRelationResult, CallRelationService, CallerInventoryCoverage,
};

use brokk_bifrost_core::analyzer::usages::model::UsageProofAuthority;

use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_analysis::analyzer::multi_analyzer::resolve_analyzer;

use brokk_bifrost_core::hash::HashMap;

pub(crate) struct RustNativeCallRelations;

impl CallRelationProvider for RustNativeCallRelations {
    fn supports_incoming_in_file(&self) -> bool {
        true
    }

    /// Canonical inverse rows carry real proof tiers, so an omission this
    /// provider reports is a gap in an inventory it claims to have enumerated.
    fn proof_authority(&self) -> UsageProofAuthority {
        UsageProofAuthority::Native
    }

    fn incoming(
        &self,
        analyzer: &dyn IAnalyzer,
        target: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        let fallback = CancellationToken::new();
        let cancellation = cancellation.unwrap_or(&fallback);
        if cancellation.is_cancelled() {
            return CallRelationResult {
                caller_inventory: CallerInventoryCoverage::Incomplete,
                cancelled: true,
                ..CallRelationResult::default()
            };
        }
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return unavailable(
                "native_analyzer_unavailable",
                "Rust analyzer is unavailable",
                target,
            );
        };
        let selected = with_rust_selected_reverse_queries(rust, cancellation, |queries| {
            queries.incoming_calls_for(std::slice::from_ref(target), limits)
        });
        let mut result = match selected {
            RustSelectedReverseOutcome::Ready(Some(mut results)) => {
                assert_eq!(
                    results.len(),
                    1,
                    "one requested incoming target has one result"
                );
                results.pop().expect("one incoming result")
            }
            RustSelectedReverseOutcome::Ready(None) => unavailable(
                "native_incoming_unavailable",
                "selected incoming query stopped without a result",
                target,
            ),
            RustSelectedReverseOutcome::Unavailable(reason) => {
                unavailable("native_unavailable", reason, target)
            }
            RustSelectedReverseOutcome::Stale(reason) => {
                unavailable("native_stale", reason, target)
            }
            RustSelectedReverseOutcome::StoreError(reason) => {
                unavailable("native_store_error", reason, target)
            }
            RustSelectedReverseOutcome::Cancelled => CallRelationResult {
                caller_inventory: CallerInventoryCoverage::Incomplete,
                cancelled: true,
                ..CallRelationResult::default()
            },
        };
        if cancellation.is_cancelled() {
            result.sites.clear();
            result.cancelled = true;
            result.caller_inventory = CallerInventoryCoverage::Incomplete;
        }
        result
    }

    fn incoming_in_file(
        &self,
        analyzer: &dyn IAnalyzer,
        file: &ProjectFile,
        forward: &EdgeDerivationResult,
        targets: &[CodeUnit],
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> Option<Vec<CallRelationResult>> {
        let fallback = CancellationToken::new();
        let cancellation = cancellation.unwrap_or(&fallback);
        let unavailable_all = |kind: &str, message: &str| {
            targets
                .iter()
                .map(|target| unavailable(kind, message, target))
                .collect()
        };
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return Some(unavailable_all(
                "native_analyzer_unavailable",
                "Rust analyzer is unavailable",
            ));
        };
        // `forward` was resolved from unit summary rows (re-exports and globs
        // are summary joins), which no file key names.
        rust.record_forward_scope_reads(file);
        // The dispatch question concerns the target's own contract and owner
        // rows, not the file, so only the selected operation can answer it.
        let selected = with_rust_selected_reverse_queries(rust, cancellation, |queries| {
            let queries = queries.selected_queries();
            let mut results = Vec::with_capacity(targets.len());
            // One pass over the file's edges, so a target costs only its own.
            let mut edges_by_target: HashMap<&CodeUnit, Vec<_>> = HashMap::default();
            for edge in &forward.edges {
                edges_by_target.entry(&edge.target).or_default().push(edge);
            }
            let mut remaining = limits;
            for target in targets {
                let limits = remaining;
                if let Some(result) = CallRelationService::incoming_preflight(target, limits) {
                    results.push(result);
                    continue;
                }
                let mut result = CallRelationResult {
                    caller_inventory: if forward.completeness.is_complete() {
                        CallerInventoryCoverage::Complete
                    } else {
                        CallerInventoryCoverage::Incomplete
                    },
                    diagnostics: incomplete_diagnostics(forward, target),
                    ..CallRelationResult::default()
                };
                // Each edge carries itself as metadata: only the call sites the
                // projection keeps unproven need their reference, and an import
                // or type edge at the same token can have one per namespace.
                let rows = edges_by_target
                    .get(target)
                    .into_iter()
                    .flatten()
                    .map(|edge| (*edge, *edge));
                let mut dispatch = |target: &CodeUnit| queries.unenumerable_member_dispatch(target);
                let mut admitted_sources =
                    AdmittedRustCallSources::new(rust.analyzer_store().retention_budget());
                let mut projection =
                    RustIncomingProjection::new(rust, &mut dispatch, &mut admitted_sources);
                if let Some(diagnostic) = projection.file_inventory_diagnostic(file, target) {
                    result.caller_inventory = CallerInventoryCoverage::Incomplete;
                    if !result.diagnostics.contains(&diagnostic) {
                        result.diagnostics.push(diagnostic);
                    }
                }
                let Some(sites) = project_selected_incoming(
                    &mut projection,
                    target,
                    rows,
                    limits,
                    cancellation,
                    &mut result,
                )?
                else {
                    return Ok(None);
                };
                drop(projection);
                let mut references = Vec::new();
                for edge in finish_incoming_sites(sites, &mut result) {
                    let Some(reference) = queries.call_reference_in_file(
                        &edge.site.file,
                        edge.site.range.start_byte,
                        edge.site.range.end_byte,
                    )?
                    else {
                        return Ok(None);
                    };
                    references.push((reference, edge.site.file.clone(), edge.site.range));
                }
                admitted_sources.retain_for_rechecks(references.iter().map(|(_, file, _)| file));
                let Some(result) = finish_rust_incoming(
                    references,
                    &mut admitted_sources,
                    result,
                    target,
                    queries,
                    limits,
                    cancellation,
                )?
                else {
                    return Ok(None);
                };
                remaining.max_files = remaining
                    .max_files
                    .saturating_sub(result.work.scanned_files);
                remaining.max_source_bytes = remaining
                    .max_source_bytes
                    .saturating_sub(result.work.scanned_source_bytes);
                remaining.max_candidates = remaining
                    .max_candidates
                    .saturating_sub(result.work.examined_candidates);
                results.push(result);
            }
            Ok(Some(results))
        });
        let mut results = match selected {
            RustSelectedReverseOutcome::Ready(Some(results)) => results,
            RustSelectedReverseOutcome::Ready(None) => targets
                .iter()
                .map(|_| CallRelationResult {
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    cancelled: true,
                    ..CallRelationResult::default()
                })
                .collect(),
            RustSelectedReverseOutcome::Unavailable(reason) => {
                unavailable_all("native_unavailable", &reason)
            }
            RustSelectedReverseOutcome::Stale(reason) => unavailable_all("native_stale", &reason),
            RustSelectedReverseOutcome::StoreError(reason) => {
                unavailable_all("native_store_error", &reason)
            }
            RustSelectedReverseOutcome::Cancelled => targets
                .iter()
                .map(|_| CallRelationResult {
                    caller_inventory: CallerInventoryCoverage::Incomplete,
                    cancelled: true,
                    ..CallRelationResult::default()
                })
                .collect(),
        };
        if cancellation.is_cancelled() {
            for result in &mut results {
                result.sites.clear();
                result.cancelled = true;
                result.caller_inventory = CallerInventoryCoverage::Incomplete;
            }
        }
        Some(results)
    }

    fn outgoing(
        &self,
        analyzer: &dyn IAnalyzer,
        caller: &CodeUnit,
        limits: CallRelationLimits,
        cancellation: Option<&CancellationToken>,
    ) -> CallRelationResult {
        let fallback = CancellationToken::new();
        let cancellation = cancellation.unwrap_or(&fallback);
        let Some(rust) = resolve_analyzer::<RustAnalyzer>(analyzer) else {
            return unavailable(
                "native_analyzer_unavailable",
                "Rust analyzer is unavailable",
                caller,
            );
        };
        crate::analyzer::rust::native_outgoing::outgoing(
            rust,
            caller,
            limits,
            limits.receiver_budget,
            cancellation,
        )
    }

    fn dispatch_special_call_site(
        &self,
        request: CallDispatchLanguageRequest<'_>,
    ) -> Option<CallDispatchLookup> {
        crate::analyzer::rust::format_macro_dispatch::dispatch(request, None)
    }
}

fn unavailable(kind: &str, _message: impl Into<String>, subject: &CodeUnit) -> CallRelationResult {
    CallRelationResult {
        caller_inventory: CallerInventoryCoverage::Incomplete,
        diagnostics: vec![diagnostic(
            kind,
            CallRelationDiagnosticPayload::Failure {
                reason: CallRelationFailure::Upstream { kind: kind.into() },
            },
            subject.fq_name(),
        )],
        ..CallRelationResult::default()
    }
}

/// Rich incoming adapter. The paired identities are emitted together with
/// reverse rows, before any presentation sorting or non-call omission.
pub(crate) fn project_rust_rich_call_relation(
    rust: &RustAnalyzer,
    target: &CodeUnit,
    selected: &EdgeDerivationResult,
    references: &[brokk_bifrost_resolution::resolution::model::SemanticId],
    queries: &mut dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_reverse::SelectedRustReverseQueries,
    limits: brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits,
    cancellation: &CancellationToken,
) -> brokk_bifrost_analysis::analyzer::store::Result<Option<CallRelationResult>> {
    assert_eq!(selected.edges.len(), references.len());
    let mut result = CallRelationResult {
        caller_inventory: if matches!(selected.completeness, EdgeCompleteness::Complete) {
            CallerInventoryCoverage::Complete
        } else {
            CallerInventoryCoverage::Incomplete
        },
        diagnostics: incomplete_diagnostics(selected, target),
        ..CallRelationResult::default()
    };
    let mut dispatch = |target: &CodeUnit| queries.unenumerable_member_dispatch(target);
    let mut admitted_sources =
        AdmittedRustCallSources::new(rust.analyzer_store().retention_budget());
    let Some(sites) = project_selected_incoming(
        &mut RustIncomingProjection::new(rust, &mut dispatch, &mut admitted_sources),
        target,
        selected
            .edges
            .iter()
            .zip(references.iter().copied())
            .map(|(edge, reference)| (edge, (reference, edge.site.file.clone(), edge.site.range))),
        limits,
        cancellation,
        &mut result,
    )?
    else {
        return Ok(None);
    };
    let references = finish_incoming_sites(sites, &mut result);
    admitted_sources.retain_for_rechecks(references.iter().map(|(_, file, _)| file));
    finish_rust_incoming(
        references,
        &mut admitted_sources,
        result,
        target,
        queries,
        limits,
        cancellation,
    )
}

/// Scan-local producer reasons of one call scan, interned by `SemanticId` as
/// answers arrive (#14457). Unseen reasons wait in one bounded page; a full
/// page is projected through the selected operation into the scan's call-read
/// pool, so retained producer metadata and the projection's SQL bind follow
/// the page size rather than the number of calls or distinct reasons.
pub(super) struct CallReasonPages<'a> {
    reads: brokk_bifrost_analysis::analyzer::usages::get_definition::CallReadPool<'a>,
    page: Vec<brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedCallReason>,
    paged: brokk_bifrost_core::hash::HashSet<brokk_bifrost_resolution::resolution::model::SemanticId>,
    page_limit: usize,
}

/// Projects one page of distinct producer reasons through the selected
/// operation's `diagnostic_read_causes`; `None` stops the scan.
pub(super) type CallReasonProjection<'q> = dyn FnMut(
        &[brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedCallReason],
    ) -> brokk_bifrost_analysis::analyzer::store::Result<
        Option<
            Vec<(
                brokk_bifrost_resolution::resolution::model::SemanticId,
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete,
            )>,
        >,
    > + 'q;

impl<'a> CallReasonPages<'a> {
    pub(super) fn new(budget: &'a brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
        Self::with_page_limit(
            budget,
            brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::MAX_CALL_REASONS_PER_PROJECTION,
        )
    }

    fn with_page_limit(
        budget: &'a brokk_bifrost_core::retention_budget::RetentionBudget,
        page_limit: usize,
    ) -> Self {
        assert!(
            (1..=brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::MAX_CALL_REASONS_PER_PROJECTION)
                .contains(&page_limit)
        );
        Self {
            reads: brokk_bifrost_analysis::analyzer::usages::get_definition::CallReadPool::new(
                budget,
            ),
            page: Vec::new(),
            paged: Default::default(),
            page_limit,
        }
    }

    /// Interns `reasons`, cloning only producers this scan has not seen and
    /// projecting each page as it fills. `Ok(false)` means projection stopped.
    pub(super) fn intern<'r>(
        &mut self,
        reasons: impl IntoIterator<
            Item = &'r brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedCallReason,
        >,
        project: &mut CallReasonProjection<'_>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        for reason in reasons {
            let semantic = reason.semantic();
            if self.reads.contains_producer(semantic) || !self.paged.insert(semantic) {
                continue;
            }
            self.page.push(reason.clone());
            if self.page.len() == self.page_limit && !self.project_page(project)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Projects the remaining, possibly empty, page. Afterwards every interned
    /// producer has its read slot. `Ok(false)` means projection stopped.
    pub(super) fn finish_page(
        &mut self,
        project: &mut CallReasonProjection<'_>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        self.project_page(project)
    }

    fn project_page(
        &mut self,
        project: &mut CallReasonProjection<'_>,
    ) -> brokk_bifrost_analysis::analyzer::store::Result<bool> {
        let Some(read_causes) = project(&self.page)? else {
            return Ok(false);
        };
        let mut read_causes = read_causes.into_iter().collect::<HashMap<_, _>>();
        for reason in self.page.drain(..) {
            self.reads
                .record_producer(reason.semantic(), read_causes.remove(&reason.semantic()));
        }
        self.paged.clear();
        Ok(true)
    }

    /// Reads for a completion whose producers were interned and projected.
    pub(super) fn completion_reads(
        &mut self,
        completion: &brokk_bifrost_resolution::resolution::model::ResolutionCompletion,
    ) -> Vec<brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationRead> {
        assert!(
            self.page.is_empty(),
            "completion reads follow the page projection"
        );
        self.reads.completion_reads(completion)
    }
}

/// Both incoming directions finish with the same binding rechecks of the
/// deduplicated sites that stayed unproven, given by their references.
fn finish_rust_incoming(
    incomplete_binding_references: Vec<(
        brokk_bifrost_resolution::resolution::model::SemanticId,
        ProjectFile,
        brokk_bifrost_core::analyzer::model::Range,
    )>,
    admitted_sources: &mut AdmittedRustCallSources<'_>,
    mut result: CallRelationResult,
    target: &CodeUnit,
    queries: &mut dyn brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_reverse::SelectedRustReverseQueries,
    limits: CallRelationLimits,
    cancellation: &CancellationToken,
) -> brokk_bifrost_analysis::analyzer::store::Result<Option<CallRelationResult>> {
    use brokk_bifrost_resolution::resolution::batch::MAX_REFERENCE_SEEDS_PER_BATCH;
    use brokk_bifrost_resolution::resolution::model::ResolutionCompletion;

    let mut reasons = CallReasonPages::new(admitted_sources.budget);
    let mut time_budget_exhausted = false;
    let mut omitted_by_lane = HashMap::<&str, usize>::default();
    let projection_limits_exceeded = result.truncated;
    let chunks = incomplete_binding_references.chunks(MAX_REFERENCE_SEEDS_PER_BATCH);
    let chunk_count = chunks.len();
    for (chunk_index, references) in chunks.enumerate() {
        if time_budget_exhausted {
            admitted_sources.clear();
            *omitted_by_lane.entry("time_budget").or_default() += references.len();
            result.truncated = true;
            continue;
        }
        let aliases = references
            .iter()
            .map(|(reference, _, _)| *reference)
            .collect::<Vec<_>>();
        let Some(answers) = queries.resolve_references(&aliases)? else {
            return Ok(None);
        };
        assert_eq!(answers.len(), references.len());
        // Producer reasons recur across call sites (for example unwrap
        // transfers); each distinct producer is projected once per scan.
        let answered = answers
            .iter()
            .filter_map(|slot| match slot {
                brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_reverse::ReferenceResolution::Answered(answers) => Some(answers),
                _ => None,
            })
            .flatten()
            .flat_map(|answer| answer.reasons.iter());
        let mut project = |page: &[_]| queries.diagnostic_read_causes(page, &*admitted_sources);
        if !reasons.intern(answered, &mut project)? || !reasons.finish_page(&mut project)? {
            return Ok(None);
        }
        // Later chunks can name a new producer in an earlier caller file, so
        // its own last reference is not a safe per-file release boundary.
        // After the final metadata projection, no answer assembly borrows views.
        if chunk_index + 1 == chunk_count {
            admitted_sources.clear();
        }
        for ((_, file, range), slot) in references.iter().zip(answers) {
            use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_reverse::ReferenceOmission;

            use brokk_bifrost_analysis::analyzer::store::resolution_operation::rust_reverse::ReferenceResolution;
            let answers = match slot {
                ReferenceResolution::Answered(answers) => answers,
                ReferenceResolution::Omitted(reason) => {
                    if matches!(reason, ReferenceOmission::UnsupportedContext) {
                        let reason = EdgeIncompleteReason::RustUnownedReverseCaller;
                        result.diagnostics.push(diagnostic(
                            incomplete_reason_kind(&reason),
                            CallRelationDiagnosticPayload::RustInventoryIncomplete {
                                target: target.fq_name().to_string(),
                                reason: (&reason).into(),
                            },
                            target.fq_name().to_string(),
                        ));
                        result.caller_inventory = CallerInventoryCoverage::Incomplete;
                        continue;
                    }
                    let (lane, is_time_budget) = match reason {
                        ReferenceOmission::UnsupportedContext => unreachable!(),
                        ReferenceOmission::ReceiverBudget(limit) => (limit.as_str(), false),
                        ReferenceOmission::TimeBudgetExceeded => ("time_budget", true),
                    };
                    *omitted_by_lane.entry(lane).or_default() += 1;
                    result.truncated = true;
                    time_budget_exhausted |= is_time_budget;
                    continue;
                }
            };
            for selected in answers {
                let answer = selected.resolution;
                let incomplete_reads = reasons.completion_reads(&answer.call_target_completion());
                if answer.call_target_completion() == ResolutionCompletion::Complete
                    && answer.binding().targets().len() <= 1
                {
                    continue;
                }
                let semantics = call_relation_diagnostic_semantics(&answer);
                let Some(projected) = queries.diagnostic_definitions(&semantics)? else {
                    return Ok(None);
                };
                assert_eq!(semantics.len(), projected.len());
                let canonical = semantics
                    .into_iter()
                    .zip(projected)
                    .map(|(id, target)| (id, CallRelationCanonicalTarget::from_projection(&target)))
                    .collect::<HashMap<_, _>>();
                let project = |id| {
                    canonical
                        .get(&id)
                        .expect("every diagnostic semantic has a projection slot")
                        .clone()
                };

                if answer.call_target_completion() != ResolutionCompletion::Complete {
                    result.diagnostics.push(
                        diagnostic(
                            "native_call_resolution_incomplete",
                            CallRelationDiagnosticPayload::RustSelectedIncomplete {
                                completion: CallRelationCompletion::from_resolution(
                                    &answer.call_target_completion(),
                                    project,
                                ),
                                receivers: CallRelationReceiverDisposition::from_resolution(
                                    answer.callable_receiver_dispositions(),
                                    project,
                                ),
                            }
                            .at(file, Some(*range)),
                            target.fq_name(),
                        )
                        .with_incomplete_reads(incomplete_reads),
                    );
                }
                if answer.binding().targets().len() > 1 {
                    result.diagnostics.push(
                        CallRelationDiagnostic::new(
                            CallRelationDiagnosticCode::TargetsAmbiguous,
                            CallRelationDiagnosticPayload::RustSelectedAmbiguous {
                                targets: {
                                    let mut targets = answer
                                        .binding()
                                        .targets()
                                        .iter()
                                        .copied()
                                        .map(project)
                                        .collect::<Vec<_>>();
                                    targets.sort();
                                    targets
                                },
                            }
                            .at(file, Some(*range)),
                            target.fq_name(),
                        )
                        .with_count(answer.binding().targets().len()),
                    );
                }
            }
        }
        if time_budget_exhausted {
            admitted_sources.clear();
        }
    }
    admitted_sources.clear();
    for (lane, omitted) in omitted_by_lane {
        if lane == "time_budget" {
            result.diagnostics.retain(|diagnostic| {
                !(diagnostic.code == CallRelationDiagnosticCode::AnalysisFailed
                    && diagnostic.reason_kind.as_deref() == Some("time_budget"))
            });
        }
        result.diagnostics.push(
            CallRelationDiagnostic::new(
                CallRelationDiagnosticCode::BudgetExhausted,
                CallRelationDiagnosticPayload::RustIncomingOmitted {
                    lane: lane.to_string(),
                    count: omitted,
                },
                target.fq_name().to_string(),
            )
            .with_count(omitted),
        );
    }
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    if projection_limits_exceeded && !result.scan_grant_refused() {
        result.diagnostics.push(CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::BudgetExhausted,
            CallRelationDiagnosticPayload::RustIncomingBudget { limits },
            target.fq_name().to_string(),
        ));
    }
    CallRelationDiagnostic::deduplicate(&mut result.diagnostics);
    if cancellation.is_cancelled() {
        return Ok(None);
    }
    if result.truncated {
        result.caller_inventory = CallerInventoryCoverage::Incomplete;
    }
    Ok(Some(result.with_diagnostic_limits(limits)))
}

#[cfg(test)]
thread_local! {
    static INCOMING_DIAGNOSTIC_OID_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INCOMING_DIAGNOSTIC_INDEX_COPIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct AdmittedRustCallSource {
    blob_oid: git2::Oid,
    source: String,
    line_starts: Vec<usize>,
    needed_for_rechecks: bool,
    _charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

struct AdmittedRustCallSources<'owner> {
    files: HashMap<ProjectFile, AdmittedRustCallSource>,
    index_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
    #[cfg(test)]
    retention_validations: usize,
    #[cfg(test)]
    source_copies: usize,
    #[cfg(test)]
    line_index_copies: usize,
    budget: &'owner brokk_bifrost_core::retention_budget::RetentionBudget,
}
impl<'owner> AdmittedRustCallSources<'owner> {
    fn new(budget: &'owner brokk_bifrost_core::retention_budget::RetentionBudget) -> Self {
        Self {
            files: Default::default(),
            index_charge: Default::default(),
            #[cfg(test)]
            retention_validations: 0,
            #[cfg(test)]
            source_copies: 0,
            #[cfg(test)]
            line_index_copies: 0,
            budget,
        }
    }

    fn retain(
        &mut self,
        file: &ProjectFile,
        oid: git2::Oid,
        source: &str,
        lines: &[usize],
    ) -> bool {
        use brokk_bifrost_core::{
            allocation_size::allocation_size,
            hash::{allocated_table_slot_bytes, map_with_capacity},
            retention_budget::AllocationCharge,
        };
        if self.files.contains_key(file) {
            return true;
        }
        // The scan grant bounds scan work; the owner budget separately bounds
        // retained diagnostic copies. Refusal changes only optional decoration.
        let bytes = allocation_size(source.len())
            .saturating_add(allocation_size(std::mem::size_of_val(lines)))
            .saturating_add(file.allocated_heap_bytes());
        let charge = AllocationCharge::acquire(self.budget, bytes);
        if !charge.is_charged() {
            return false;
        }
        if self.files.len() == self.files.capacity() {
            // Request at least the standard table's three-element minimum so
            // the shared slot estimator covers the backing before allocation.
            let requested = self.files.capacity().saturating_mul(2).max(3);
            let bytes =
                allocated_table_slot_bytes::<(ProjectFile, AdmittedRustCallSource)>(requested);
            let index_charge = AllocationCharge::acquire(self.budget, bytes);
            if !index_charge.is_charged() {
                return false;
            }
            let mut grown = map_with_capacity(requested);
            assert!(
                allocated_table_slot_bytes::<(ProjectFile, AdmittedRustCallSource)>(
                    grown.capacity()
                ) <= bytes
            );
            // Both tables really coexist during growth, so both charges stay
            // live until the old backing is dropped by the replacement.
            grown.extend(self.files.drain());
            self.files = grown;
            self.index_charge = index_charge;
        }
        #[cfg(test)]
        {
            self.source_copies += 1;
            self.line_index_copies += 1;
            INCOMING_DIAGNOSTIC_INDEX_COPIES.with(|count| count.set(count.get() + 1));
        }
        self.files.insert(
            file.clone(),
            AdmittedRustCallSource {
                blob_oid: oid,
                source: source.to_owned(),
                line_starts: lines.to_vec(),
                needed_for_rechecks: false,
                _charge: charge,
            },
        );
        true
    }

    fn retain_for_rechecks<'a>(&mut self, files: impl Iterator<Item = &'a ProjectFile>) {
        for source in self.files.values_mut() {
            source.needed_for_rechecks = false;
        }
        for file in files {
            if let Some(source) = self.files.get_mut(file) {
                source.needed_for_rechecks = true;
            }
        }
        self.files.retain(|_, source| source.needed_for_rechecks);
        // Keep the already charged backing; shrinking would allocate another
        // table, and entry removal does not release live table slots.
    }

    fn clear(&mut self) {
        self.files = Default::default();
        self.index_charge = Default::default();
    }
}

impl brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedCallDiagnosticSources for AdmittedRustCallSources<'_> {
    fn source(&self, file: &ProjectFile) -> Option<brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedCallDiagnosticSource<'_>> {
        self.files.get(file).map(|source|
            brokk_bifrost_analysis::analyzer::store::resolution_operation::native_units::SelectedCallDiagnosticSource {
                blob_oid: source.blob_oid, source: &source.source, line_starts: &source.line_starts,
            })
    }
}

struct RustIncomingProjection<'a, 'owner>(
    &'a RustAnalyzer,
    &'a mut dyn FnMut(&CodeUnit) -> brokk_bifrost_analysis::analyzer::store::Result<Option<bool>>,
    &'a mut AdmittedRustCallSources<'owner>,
    HashMap<
        ProjectFile,
        (
            git2::Oid,
            brokk_bifrost_core::retention_budget::AllocationCharge,
        ),
    >,
    brokk_bifrost_core::retention_budget::AllocationCharge,
);

impl<'a, 'owner> RustIncomingProjection<'a, 'owner> {
    fn new(
        rust: &'a RustAnalyzer,
        dispatch: &'a mut dyn FnMut(
            &CodeUnit,
        ) -> brokk_bifrost_analysis::analyzer::store::Result<
            Option<bool>,
        >,
        sources: &'a mut AdmittedRustCallSources<'owner>,
    ) -> Self {
        Self(
            rust,
            dispatch,
            sources,
            HashMap::default(),
            Default::default(),
        )
    }

    fn remember_validated_oid(&mut self, file: &ProjectFile, oid: git2::Oid) {
        use brokk_bifrost_core::{
            hash::{allocated_table_slot_bytes, map_with_capacity},
            retention_budget::AllocationCharge,
        };
        assert!(
            !self.3.contains_key(file),
            "each file is admitted once per projection"
        );
        // This table serves optional decoration only, including for files
        // whose calls all prove. Refusal must not retain even their paths.
        let key_charge = AllocationCharge::acquire(self.2.budget, file.allocated_heap_bytes());
        if !key_charge.is_charged() {
            return;
        }
        if self.3.len() == self.3.capacity() {
            let requested = self.3.capacity().saturating_mul(2).max(3);
            let bytes = allocated_table_slot_bytes::<(ProjectFile, (git2::Oid, AllocationCharge))>(
                requested,
            );
            let index_charge = AllocationCharge::acquire(self.2.budget, bytes);
            if !index_charge.is_charged() {
                return;
            }
            let mut grown = map_with_capacity(requested);
            assert!(
                allocated_table_slot_bytes::<(ProjectFile, (git2::Oid, AllocationCharge))>(
                    grown.capacity()
                ) <= bytes
            );
            grown.extend(self.3.drain());
            self.3 = grown;
            self.4 = index_charge;
        }
        self.3.insert(file.clone(), (oid, key_charge));
        #[cfg(test)]
        INCOMING_DIAGNOSTIC_OID_ENTRIES.with(|count| count.set(count.get() + 1));
    }
}

impl IncomingCallProjection for RustIncomingProjection<'_, '_> {
    type Error = brokk_bifrost_analysis::analyzer::store::StoreError;

    fn file_inventory_diagnostic(
        &mut self,
        file: &ProjectFile,
        target: &CodeUnit,
    ) -> Option<CallRelationDiagnostic> {
        let recovered = self
            .0
            .structural_fact_providers()
            .into_iter()
            .any(|provider| {
                provider
                    .structural_facts(file)
                    .is_some_and(|facts| !facts.recovered_regions().is_empty())
            });
        recovered.then(|| {
            let reason = EdgeIncompleteReason::InverseIndexResolutionIncomplete;
            diagnostic(
                incomplete_reason_kind(&reason),
                CallRelationDiagnosticPayload::RustInventoryIncomplete {
                    target: target.fq_name().to_string(),
                    reason: (&reason).into(),
                },
                target.fq_name().to_string(),
            )
        })
    }

    fn unenumerable_dispatch(&mut self, target: &CodeUnit) -> Result<bool, Self::Error> {
        // The answer reads the target blob's contract and owner rows.
        // Rust has one parse variant, independent of project configuration.
        match self.0.indexed_blob_oid(target.source()) {
            Some(oid) => self.0.record_read(self.0.inner.file_read_key(
                target.source(),
                oid,
                brokk_bifrost_core::gitblob::ParseVariant::Empty,
            )),
            None => self.0.record_unattributed_read(),
        }
        // Cancellation (None) leaves the inventory open.
        Ok(self.1(target)?.unwrap_or(true))
    }

    fn load_file(
        &mut self,
        file: &ProjectFile,
        budget: &mut IncomingFileBudget<'_>,
        _diagnostics: &mut Vec<CallRelationDiagnostic>,
    ) -> Result<IncomingFile, Self::Error> {
        let source = self.0.indexed_source(file).ok_or_else(|| {
            Self::Error::new(format!(
                "selected incoming call has no indexed source for {file}"
            ))
        })?;
        if !budget.admit_source(source.len()) {
            return Ok(IncomingFile::Rejected);
        }
        let facts = self
            .0
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(file));
        let selected_oid = self.0.inner.selected_native_content_oid(file, &source);
        if selected_oid.is_none()
            || facts
                .as_ref()
                .is_some_and(|facts| facts.source() != source.as_str())
        {
            return Err(Self::Error::new(format!(
                "selected Rust incoming call source authority changed for {file}",
            )));
        }
        if facts.is_some() {
            self.remember_validated_oid(
                file,
                selected_oid.expect("source authority validated above"),
            );
        }
        Ok(IncomingFile::Loaded(facts))
    }

    fn retain_diagnostic_source(
        &mut self,
        file: &ProjectFile,
        facts: &brokk_bifrost_analysis::analyzer::structural::FileFacts,
    ) -> Result<(), Self::Error> {
        if self.2.files.contains_key(file) {
            return Ok(());
        }
        #[cfg(test)]
        {
            self.2.retention_validations += 1;
        }
        let Some(&(oid, _)) = self.3.get(file) else {
            // Optional OID bookkeeping was refused during source admission.
            return Ok(());
        };
        self.2
            .retain(file, oid, facts.source(), facts.line_starts());
        Ok(())
    }

    fn join_reuse_verdict(
        &self,
        verdict: brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
    ) {
        brokk_bifrost_analysis::analyzer::IAnalyzer::join_reuse_verdict(self.0, verdict);
    }

    fn report_issue(&self, issue: IncomingProjectionIssue<'_>) -> CallRelationDiagnostic {
        match issue {
            IncomingProjectionIssue::FactsUnavailable(file) => diagnostic(
                "structural_facts_unavailable",
                CallRelationDiagnosticPayload::RustFactsUnavailable.at(file, None),
                "call_source".to_string(),
            ),
            IncomingProjectionIssue::OwnerUnavailable(edge) => diagnostic(
                "enclosing_caller_unavailable",
                CallRelationDiagnosticPayload::RustOwnerUnavailable {
                    enclosing: edge.site.enclosing.as_ref().map(Into::into),
                }
                .at(&edge.site.file, Some(edge.site.range)),
                "call_source".to_string(),
            ),
        }
    }
}

/// Project one completed selected reverse result into the public call
/// relation shape without rerunning resolution.
///
/// The selected result is already the authority for source identity, caller
/// identity, target identity, and proof. This function only supplies the
/// source-level call shape needed by [`CallSite`]. It retains known rows when
/// the native inventory is incomplete and reports the incompleteness as
/// structured diagnostics instead of turning it into an empty answer or a
/// fabricated truncation.
#[cfg(test)]
pub(crate) fn project_rust_call_relation(
    rust: &RustAnalyzer,
    queries: &mut dyn crate::analyzer::rust::selected_reverse::RustSelectedReverseQueries,
    target: &CodeUnit,
    selected: &EdgeDerivationResult,
    cancellation: &CancellationToken,
) -> CallRelationResult {
    let mut result = CallRelationResult {
        caller_inventory: if selected.completeness.is_complete() {
            CallerInventoryCoverage::Complete
        } else {
            CallerInventoryCoverage::Incomplete
        },
        diagnostics: incomplete_diagnostics(selected, target),
        ..CallRelationResult::default()
    };
    let mut dispatch = |target: &CodeUnit| queries.unenumerable_member_dispatch(target);
    let mut admitted_sources =
        AdmittedRustCallSources::new(rust.analyzer_store().retention_budget());
    if let Some(sites) = project_selected_incoming(
        &mut RustIncomingProjection::new(rust, &mut dispatch, &mut admitted_sources),
        target,
        selected.edges.iter().map(|edge| (edge, ())),
        CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: usize::MAX,
            max_source_bytes: usize::MAX,
            max_candidates: usize::MAX,
        },
        cancellation,
        &mut result,
    )
    .expect("selected source authority is unchanged")
    {
        finish_incoming_sites(sites, &mut result);
    }
    result
}

fn incomplete_diagnostics(
    selected: &EdgeDerivationResult,
    target: &CodeUnit,
) -> Vec<CallRelationDiagnostic> {
    let mut diagnostics = Vec::new();
    for site in &selected.advisory_inactive_cfg_sites {
        diagnostics.push(CallRelationDiagnostic::new(
            CallRelationDiagnosticCode::InactiveCfgSite,
            CallRelationDiagnosticPayload::RustInactiveCfgSite {
                target: target.fq_name().to_string(),
                file: site.file.clone(),
                line: site.line,
                cfg_predicate: site.cfg_predicate.clone(),
            },
            target.fq_name().to_string(),
        ));
    }
    let EdgeCompleteness::Incomplete { reasons } = &selected.completeness else {
        return diagnostics;
    };
    for reason in reasons {
        match reason {
            EdgeIncompleteReason::InactiveCfgTarget(site) => {
                diagnostics.push(CallRelationDiagnostic::new(
                    CallRelationDiagnosticCode::InactiveCfgTarget,
                    CallRelationDiagnosticPayload::RustInactiveCfgTarget {
                        target: target.fq_name().to_string(),
                        file: site.file.clone(),
                        line: site.line,
                        cfg_predicate: site.cfg_predicate.clone(),
                    },
                    target.fq_name().to_string(),
                ));
            }
            _ => {
                diagnostics.push(diagnostic(
                    incomplete_reason_kind(reason),
                    CallRelationDiagnosticPayload::RustInventoryIncomplete {
                        target: target.fq_name().to_string(),
                        reason: reason.into(),
                    },
                    target.fq_name().to_string(),
                ));
            }
        }
    }
    diagnostics
}

fn incomplete_reason_kind(reason: &EdgeIncompleteReason) -> &'static str {
    reason.label()
}

fn diagnostic(
    reason_kind: &str,
    message: impl Into<LocatedCallRelationDiagnostic>,
    context: String,
) -> CallRelationDiagnostic {
    CallRelationDiagnostic::analysis_failed(message, context, reason_kind.to_owned())
}

#[cfg(test)]
mod tests {

    use crate::analyzer::rust::native_call_projection::*;

    use crate::analyzer::rust::selected_reverse::RustSelectedReverseOutcome;

    use crate::analyzer::rust::selected_reverse::with_rust_selected_reverse_queries;

    use brokk_bifrost_core::analyzer::structural::edges::EdgeProvenance;

    use brokk_bifrost_core::analyzer::usages::model::UsageProof;

    use brokk_bifrost_analysis::analyzer::usages::get_definition::call_sites::CallSyntaxKind;

    use crate::analyzer::rust::test_support::inline_source_project;

    use brokk_bifrost_core::analyzer::code_unit_index::CodeUnitIndex;

    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_core::analyzer::model::Language;

    fn rich_limits() -> brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits
    {
        brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 16,
            max_source_bytes: 64 * 1024,
            max_candidates: 64,
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: incoming scans retained source views for every complete caller through final rechecks"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: diagnostic path inventory was built before scan cancellation and file/candidate grants"
    )]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: repeated unproven sites hashed and copied an already-retained source again"
    )]
    fn native_call_source_views_follow_surviving_unproven_files() {
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        let count = 32;
        let mut project = InlineTestProject::with_language(Language::Rust).file(
            "Cargo.toml",
            "[package]\nname='decoration_files'\nversion='0.1.0'\nedition='2024'\n",
        );
        let mut root = "pub fn target() {}\n".to_owned();
        for index in 0..count {
            root.push_str(&format!("pub mod caller{index};\n"));
            project = project.file(
                format!("src/caller{index}.rs"),
                format!(
                    "// {}\npub fn caller() {{ crate::target(); }}\n",
                    "x".repeat(4096)
                ),
            );
        }
        let fixture = project.file("src/lib.rs", root).build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let target = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .unwrap();
        let cancellation = CancellationToken::new();
        let selected = with_rust_selected_reverse_queries(&rust, &cancellation, |queries| {
            let mut selected = queries
                .inverse_for(std::slice::from_ref(&target))?
                .unwrap()
                .remove(0);
            assert_eq!(selected.edges.len(), count);
            selected
                .edges
                .sort_by(|left, right| left.site.file.cmp(&right.site.file));
            // Only the first physical call needs a recheck. A weaker duplicate
            // of the second is removed by the shared site deduplicator.
            for edge in &mut selected.edges {
                edge.proof = UsageProof::Proven;
            }
            selected.edges[0].proof = UsageProof::Unproven;
            let mut shadowed = selected.edges[1].clone();
            shadowed.proof = UsageProof::Unproven;
            selected.edges.push(shadowed);
            let budget = RetentionBudget::for_test_capacity(1024 * 1024);
            let mut sources = AdmittedRustCallSources::new(&budget);
            // The bounded scan, rather than a pre-scan path inventory, owns
            // eligibility. Denied and cancelled scans never retain any path.
            let unproven = selected
                .edges
                .iter()
                .cloned()
                .map(|mut edge| {
                    edge.proof = UsageProof::Unproven;
                    edge
                })
                .collect::<Vec<_>>();
            for files_grant in [false, true] {
                let mut denied_sources = AdmittedRustCallSources::new(&budget);
                let mut denied = CallRelationResult::default();
                let mut dispatch = |_: &CodeUnit| Ok(Some(false));
                let projected = project_selected_incoming(
                    &mut RustIncomingProjection::new(&rust, &mut dispatch, &mut denied_sources),
                    &target,
                    unproven.iter().map(|edge| (edge, ())),
                    CallRelationLimits {
                        receiver_budget: Default::default(),
                        max_files: if files_grant { usize::MAX } else { 0 },
                        max_source_bytes: usize::MAX,
                        max_candidates: if files_grant { 0 } else { usize::MAX },
                    },
                    &cancellation,
                    &mut denied,
                )?
                .unwrap();
                finish_incoming_sites(projected, &mut denied);
                assert!(denied.sites.is_empty() && denied.truncated);
                assert!(denied_sources.files.is_empty());
                assert_eq!(
                    denied_sources.files.capacity(),
                    0,
                    "no retained path table before grants"
                );
                assert_eq!(budget.accounted_bytes(), 0);
                assert!(denied.budget_refusals.iter().any(|refusal| matches!((files_grant, refusal), (false, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationBudgetRefusal::Files {..}) | (true, brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationBudgetRefusal::Candidates {..}))));
            }
            let cancelled = CancellationToken::new();
            cancelled.cancel();
            let mut denied = CallRelationResult::default();
            let mut dispatch = |_: &CodeUnit| Ok(Some(false));
            assert!(
                project_selected_incoming(
                    &mut RustIncomingProjection::new(&rust, &mut dispatch, &mut sources),
                    &target,
                    unproven.iter().map(|edge| (edge, ())),
                    CallRelationLimits {
                        receiver_budget: Default::default(),
                        max_files: usize::MAX,
                        max_source_bytes: usize::MAX,
                        max_candidates: usize::MAX
                    },
                    &cancelled,
                    &mut denied
                )?
                .is_none()
            );
            assert!(denied.cancelled && sources.files.is_empty());
            assert_eq!(budget.accounted_bytes(), 0);
            let mut repeated_sources = AdmittedRustCallSources::new(&budget);
            let mut repeated_result = CallRelationResult::default();
            let mut dispatch = |_: &CodeUnit| Ok(Some(false));
            let repeated = project_selected_incoming(
                &mut RustIncomingProjection::new(&rust, &mut dispatch, &mut repeated_sources),
                &target,
                std::iter::repeat_n((&selected.edges[0], ()), 64),
                CallRelationLimits {
                    receiver_budget: Default::default(),
                    max_files: usize::MAX,
                    max_source_bytes: usize::MAX,
                    max_candidates: usize::MAX,
                },
                &cancellation,
                &mut repeated_result,
            )?
            .unwrap();
            finish_incoming_sites(repeated, &mut repeated_result);
            assert_eq!(repeated_sources.files.len(), 1);
            assert_eq!(
                repeated_sources.retention_validations, 1,
                "one retention hash/validation per file"
            );
            assert_eq!(
                repeated_sources.source_copies, 1,
                "one owned source copy per file"
            );
            assert_eq!(repeated_result.sites.len(), 1);
            drop(repeated_sources);
            assert_eq!(budget.accounted_bytes(), 0);
            let mut result = CallRelationResult::default();
            let mut dispatch = |_: &CodeUnit| Ok(Some(false));
            let sites = project_selected_incoming(
                &mut RustIncomingProjection::new(&rust, &mut dispatch, &mut sources),
                &target,
                selected
                    .edges
                    .iter()
                    .map(|edge| (edge, edge.site.file.clone())),
                CallRelationLimits {
                    receiver_budget: Default::default(),
                    max_files: usize::MAX,
                    max_source_bytes: usize::MAX,
                    max_candidates: usize::MAX,
                },
                &cancellation,
                &mut result,
            )?
            .unwrap();
            assert_eq!(
                sources.files.len(),
                2,
                "complete callers never retain source views"
            );
            let references = finish_incoming_sites(sites, &mut result);
            assert_eq!(references, [selected.edges[0].site.file.clone()]);
            sources.retain_for_rechecks(references.iter());
            assert_eq!(sources.files.len(), 1);
            assert!(sources.files.contains_key(&selected.edges[0].site.file));
            assert_eq!(result.sites.len(), count);
            let source_bytes = sources
                .files
                .values()
                .map(|source| {
                    source.source.capacity()
                        + source.line_starts.capacity() * std::mem::size_of::<usize>()
                })
                .sum::<usize>();
            assert!(
                source_bytes < 8192,
                "only the decoration file's buffers remain: {source_bytes}"
            );
            assert!(
                budget.accounted_bytes() < 16 * 1024,
                "retention follows decoration files, not all admitted callers"
            );
            assert!(result.work.scanned_source_bytes > 128 * 1024);
            drop(sources);
            assert_eq!(budget.accounted_bytes(), 0);
            Ok(())
        });
        assert!(
            matches!(selected, RustSelectedReverseOutcome::Ready(())),
            "{selected:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: retaining a lossily decoded incoming caller reread source after its admitted validation"
    )]
    fn incoming_retention_uses_frozen_admission_oid_without_source_reads() {
        use brokk_bifrost_core::analyzer::project::{Project, ProjectFileSnapshot};
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };
        struct RejectLaterReads {
            inner: Arc<dyn Project>,
            forbid: AtomicBool,
            reads: AtomicUsize,
        }
        impl Project for RejectLaterReads {
            fn all_files_with_ignore_observation_for(
                &self,
                additional_files: &std::collections::BTreeSet<ProjectFile>,
            ) -> std::io::Result<brokk_bifrost_core::analyzer::project::ObservedWorkspaceFileListing>
            {
                self.inner
                    .all_files_with_ignore_observation_for(additional_files)
            }
            fn listing_ignore_inputs_verified(
                &self,
                listing: &brokk_bifrost_core::analyzer::project::SharedWorkspaceFileListing,
            ) -> bool {
                self.inner.listing_ignore_inputs_verified(listing)
            }
            fn root(&self) -> &std::path::Path {
                self.inner.root()
            }
            fn analyzer_languages(&self) -> std::collections::BTreeSet<Language> {
                self.inner.analyzer_languages()
            }
            fn all_files(&self) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
                self.inner.all_files()
            }
            fn analyzable_files(
                &self,
                lang: Language,
            ) -> std::io::Result<std::collections::BTreeSet<ProjectFile>> {
                self.inner.analyzable_files(lang)
            }
            fn file_by_rel_path(&self, path: &std::path::Path) -> Option<ProjectFile> {
                self.inner.file_by_rel_path(path)
            }
            fn read_file_snapshot(
                &self,
                file: &ProjectFile,
            ) -> std::io::Result<ProjectFileSnapshot> {
                if self.forbid.load(Ordering::Relaxed) {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                    return Err(std::io::Error::other(
                        "source changed after incoming admission",
                    ));
                }
                self.inner.read_file_snapshot(file)
            }
            fn read_source_snapshot_limited(
                &self,
                file: &ProjectFile,
                max_bytes: usize,
            ) -> std::io::Result<Option<brokk_bifrost_core::analyzer::project::ProjectSourceSnapshot>>
            {
                if self.forbid.load(Ordering::Relaxed) {
                    self.reads.fetch_add(1, Ordering::Relaxed);
                    return Err(std::io::Error::other(
                        "source changed after incoming admission",
                    ));
                }
                self.inner.read_source_snapshot_limited(file, max_bytes)
            }
        }
        let text = "pub fn target() {} pub fn caller() { target(); }";
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='frozen_call_source'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", text)
            .build();
        let file = fixture.file("src/lib.rs");
        let raw = [b"// \xff\n".as_slice(), text.as_bytes()].concat();
        std::fs::write(file.abs_path(), &raw).unwrap();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, &raw).unwrap();
        let project = Arc::new(RejectLaterReads {
            inner: fixture.certified_project_dyn(),
            forbid: AtomicBool::new(false),
            reads: AtomicUsize::new(0),
        });
        let rust = RustAnalyzer::new(project.clone());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let target = rust
            .declarations(&file)
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .unwrap();
        let cancellation = CancellationToken::new();
        let selected = with_rust_selected_reverse_queries(&rust, &cancellation, |queries| {
            Ok(queries
                .inverse_for(std::slice::from_ref(&target))?
                .unwrap()
                .remove(0))
        });
        let RustSelectedReverseOutcome::Ready(mut selected) = selected else {
            panic!("selected caller: {selected:?}")
        };
        assert_eq!(selected.edges.len(), 1);
        assert_eq!(selected.edges[0].target, target);
        assert_eq!(selected.edges[0].site.file, file);
        assert_eq!(selected.edges[0].proof, UsageProof::Proven);
        selected.edges[0].proof = UsageProof::Unproven;
        struct ReplaceAfterLoad<'a, 'owner> {
            inner: RustIncomingProjection<'a, 'owner>,
            project: &'a RejectLaterReads,
        }
        impl IncomingCallProjection for ReplaceAfterLoad<'_, '_> {
            type Error = brokk_bifrost_store::analyzer::store::StoreError;
            fn load_file(
                &mut self,
                file: &ProjectFile,
                budget: &mut IncomingFileBudget<'_>,
                diagnostics: &mut Vec<CallRelationDiagnostic>,
            ) -> Result<IncomingFile, Self::Error> {
                let loaded = self.inner.load_file(file, budget, diagnostics)?;
                assert!(
                    matches!(&loaded, IncomingFile::Loaded(Some(facts)) if facts.source().contains('\u{fffd}'))
                );
                std::fs::write(
                    file.abs_path(),
                    "// newer source\npub fn replacement() {}\n",
                )
                .unwrap();
                self.project.forbid.store(true, Ordering::Relaxed);
                Ok(loaded)
            }
            fn retain_diagnostic_source(
                &mut self,
                file: &ProjectFile,
                facts: &brokk_bifrost_analysis::analyzer::structural::FileFacts,
            ) -> Result<(), Self::Error> {
                self.inner.retain_diagnostic_source(file, facts)
            }
            fn report_issue(&self, issue: IncomingProjectionIssue<'_>) -> CallRelationDiagnostic {
                self.inner.report_issue(issue)
            }
            fn join_reuse_verdict(
                &self,
                verdict: brokk_bifrost_analysis::analyzer::reuse_verdict::ReuseVerdict,
            ) {
                self.inner.join_reuse_verdict(verdict);
            }
        }
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut sources = AdmittedRustCallSources::new(&budget);
        let mut dispatch = |_: &CodeUnit| Ok(Some(false));
        let mut projection = ReplaceAfterLoad {
            inner: RustIncomingProjection::new(&rust, &mut dispatch, &mut sources),
            project: &project,
        };
        let mut result = CallRelationResult::default();
        let sites = project_selected_incoming(
            &mut projection,
            &target,
            selected.edges.iter().map(|edge| (edge, ())),
            rich_limits(),
            &cancellation,
            &mut result,
        )
        .unwrap()
        .unwrap();
        drop(projection);
        finish_incoming_sites(sites, &mut result);
        assert_eq!(
            result.sites.len(),
            1,
            "the admitted selected caller survives a live replacement"
        );
        assert_eq!(
            project.reads.load(Ordering::Relaxed),
            0,
            "retention must never reread validated caller source"
        );
        assert_eq!(sources.files[&file].blob_oid, oid);
        assert!(sources.files[&file].source.contains('\u{fffd}'));
        // Negative control: the removed repeated live validation would reject
        // this still-valid admitted snapshot and attempt another source read.
        assert!(
            rust.inner
                .selected_native_content_oid(&file, &sources.files[&file].source)
                .is_none()
        );
        assert_eq!(project.reads.load(Ordering::Relaxed), 1);
        assert_eq!(result.work.scanned_files, 1);
        assert!(budget.accounted_bytes() > 0);
        drop(sources);
        assert_eq!(
            budget.accounted_bytes(),
            0,
            "projection OIDs and retained views release their charges"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: retained diagnostic source views pinned whole structural facts"
    )]
    fn native_call_diagnostic_sources_release_facts_and_optional_views() {
        use brokk_bifrost_analysis::analyzer::structural::FileFacts;
        use brokk_bifrost_core::analyzer::structural::facts::StructuralFactRows;
        use brokk_bifrost_core::compact_graph::CompactRows;
        use brokk_bifrost_core::retention_budget::{RetentionBudget, SelfCharged};
        use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::SelectedCallDiagnosticSources;
        use std::sync::Arc;

        let root = tempfile::tempdir().unwrap();
        let file = ProjectFile::new(root.path(), "caller.rs");
        let text = "fn caller() {}\n".to_owned();
        let oid = git2::Oid::hash_object(git2::ObjectType::Blob, text.as_bytes()).unwrap();
        // An optional structural allocation may be returned without a charge.
        let facts = Arc::new(FileFacts::from_source_and_rows(
            text.clone(),
            Default::default(),
            StructuralFactRows::new(
                Vec::new(),
                CompactRows::from_parts(vec![0], Vec::new()),
                CompactRows::from_parts(vec![0], Vec::new()),
                Vec::new(),
            ),
        ));
        assert!(!facts.allocation_charge().is_charged());
        let weak = Arc::downgrade(&facts);
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let mut sources = AdmittedRustCallSources::new(&budget);
        sources.retain(&file, oid, &text, facts.line_starts());
        drop(facts);
        assert!(
            weak.upgrade().is_none(),
            "decoration must not pin FileFacts"
        );
        let view = sources.source(&file).unwrap();
        assert_eq!(view.blob_oid, oid);
        assert_eq!(view.source, text);
        let lines = brokk_bifrost_core::text_utils::compute_line_starts(&text);
        assert_eq!(view.line_starts, lines);
        assert!(budget.accounted_bytes() > 0);

        // Optional decoration must refuse a source larger than the existing
        // owner budget, without keeping its copy or its line index.
        let large = "x".repeat(2 * 1024 * 1024);
        let large_oid = git2::Oid::hash_object(git2::ObjectType::Blob, large.as_bytes()).unwrap();
        let next = ProjectFile::new(root.path(), "next.rs");
        sources.retain(&next, large_oid, &large, &[0]);
        assert!(sources.source(&next).is_none());
        assert!(budget.accounted_bytes() <= budget.capacity_bytes());
        assert_eq!(sources.source_copies, 1);
        assert_eq!(sources.line_index_copies, 1);
        drop(sources);
        assert_eq!(budget.accounted_bytes(), 0, "working input released");

        let budget = RetentionBudget::for_test_capacity(0);
        let mut sources = AdmittedRustCallSources::new(&budget);
        sources.retain(&file, oid, &text, &lines);
        assert!(sources.source(&file).is_none());
        assert_eq!(sources.files.capacity(), 0);
        assert_eq!(sources.source_copies, 0);
        assert_eq!(sources.line_index_copies, 0);
        assert_eq!(budget.accounted_bytes(), 0);
        drop(sources);
        assert_eq!(budget.accounted_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "0b8b2da6165d: Rust incoming diagnostic source copies bypassed the owner retention budget"
    )]
    fn incoming_retention_refusal_preserves_sites_and_typed_causes() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='retention_call_causes'\nversion='0.1.0'\nedition='2024'\n")
            .file("src/lib.rs", "pub struct Gate<T>(pub T);\nimpl<T> Gate<T> { pub fn try_start(&self) {} }\npub fn make() -> Gate<(u8,)> { Gate((1,)) }\npub fn caller() { let gate=make(); gate.try_start(); }\npub mod a; pub mod b;\n")
            .file("src/a.rs", "pub fn caller_a() { let gate=crate::make(); gate.try_start(); }\n")
            .file("src/b.rs", "pub fn caller_b() { let gate=crate::make(); gate.try_start(); }\n")
            .build();
        let mut baseline = None;
        for capacity in [0, 64 * 1024, 1024 * 1024 * 1024] {
            let rust = RustAnalyzer::new_with_config(
                fixture.project_dyn(),
                crate::analyzer::AnalyzerConfig {
                    retention_budget_bytes: Some(capacity),
                    ..Default::default()
                },
            );
            crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
            let target = rust
                .declarations(&fixture.file("src/lib.rs"))
                .into_iter()
                .find(|unit| unit.identifier() == "try_start")
                .unwrap();
            INCOMING_DIAGNOSTIC_INDEX_COPIES.with(|count| count.set(0));
            INCOMING_DIAGNOSTIC_OID_ENTRIES.with(|count| count.set(0));
            let result = RustNativeCallRelations.incoming(&rust, &target, rich_limits(), None);
            assert_eq!(result.sites.len(), 3, "capacity={capacity}: {result:?}");
            assert!(
                result
                    .sites
                    .iter()
                    .all(|site| site.proof == UsageProof::Unproven)
            );
            assert!(!result.truncated && !result.cancelled, "{result:?}");
            let mut typed_causes = Vec::new();
            let mut located = false;
            let mut lowering_reads = 0;
            for diagnostic in &result.diagnostics {
                for read in &diagnostic.incomplete_reads {
                    let brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(detail) = read.as_ref() else {
                        continue;
                    };
                    assert_eq!(
                        read.execution_cause(),
                        Some(brokk_bifrost_analysis::analyzer::read_ledger::DerivationExecutionCause::Provider)
                    );
                    let mut value: serde_json::Value = serde_json::from_str(detail).unwrap();
                    if let Some(lowering) = value.get_mut("lowering") {
                        lowering_reads += 1;
                        located |= lowering["site"].is_object();
                        if capacity == 0 {
                            assert!(lowering["site"].is_null());
                        }
                        lowering["site"] = serde_json::Value::Null;
                    }
                    typed_causes.push((
                        diagnostic.code,
                        diagnostic.reason_kind.clone(),
                        value.to_string(),
                    ));
                }
            }
            assert!(
                lowering_reads >= result.sites.len(),
                "every unproven caller keeps its typed producer cause"
            );
            if capacity == 0 {
                assert_eq!(
                    INCOMING_DIAGNOSTIC_OID_ENTRIES.with(std::cell::Cell::get),
                    0,
                    "zero owner budget retains no decoration bookkeeping"
                );
                assert_eq!(
                    INCOMING_DIAGNOSTIC_INDEX_COPIES.with(std::cell::Cell::get),
                    0
                );
            } else if capacity == 1024 * 1024 * 1024 {
                assert!(located, "room preserves existing source decoration");
                assert!(INCOMING_DIAGNOSTIC_INDEX_COPIES.with(std::cell::Cell::get) > 0);
            }
            typed_causes.sort_unstable();
            if let Some((sites, expected)) = &baseline {
                assert_eq!(&result.sites, sites);
                assert_eq!(
                    &typed_causes, expected,
                    "typed cause metadata unchanged, capacity={capacity}"
                );
            } else {
                baseline = Some((result.sites.clone(), typed_causes));
            }
            let refused = RustNativeCallRelations.incoming(
                &rust,
                &target,
                CallRelationLimits {
                    receiver_budget: Default::default(),
                    max_source_bytes: 0,
                    ..rich_limits()
                },
                None,
            );
            assert!(
                refused.scan_grant_refused() && refused.truncated,
                "{refused:?}"
            );
            assert!(
                refused
                    .diagnostics
                    .iter()
                    .any(|d| matches!(d.code, CallRelationDiagnosticCode::ScanGrantRefused(_)))
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: call diagnostics rescanned the admitted source's line index per outgoing call"
    )]
    fn native_call_gap_sites_share_admitted_source_identity_and_index() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        let body = "pub struct Gate<T>(pub T);\nimpl<T> Gate<T> { pub fn try_start(&self) {} }\npub fn make() -> Gate<(u8,)> { Gate((1,)) }\npub fn caller() { let first = make(); first.try_start(); let second = make(); second.try_start(); let third = make(); third.try_start(); }\n".replace("-> Gate", &format!("-> {}Gate", " ".repeat(8000)));
        let source = format!("// saved\n\n\n{body}");
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='call_causes'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", &source)
            .build();
        let file = fixture.file("src/lib.rs");
        let prepared = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&prepared);
        assert!(!prepared.declarations(&file).is_empty());
        let declarations = prepared.declarations(&file);
        let target = declarations
            .iter()
            .find(|unit| unit.identifier() == "try_start")
            .unwrap();
        let caller = declarations
            .iter()
            .find(|unit| unit.identifier() == "caller")
            .unwrap();
        let selected_oid = prepared
            .inner
            .selected_native_content_oid(&file, &source)
            .unwrap();
        assert_eq!(
            prepared.indexed_blob_oid(&file),
            Some(selected_oid),
            "the saved source is the build-generation source"
        );
        let facts = prepared
            .structural_fact_providers()
            .into_iter()
            .find_map(|provider| provider.structural_facts(&file))
            .unwrap();
        let mut sources =
            AdmittedRustCallSources::new(prepared.analyzer_store().retention_budget());
        sources.retain(&file, selected_oid, &source, facts.line_starts());
        use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::SelectedCallDiagnosticSources;
        // Every call borrows the admitted view's one retained line index.
        let index = sources.source(&file).unwrap().line_starts.as_ptr();
        for _ in 0..3 {
            let view = sources.source(&file).unwrap();
            assert_eq!(view.line_starts.as_ptr(), index);
            assert_eq!(view.blob_oid, selected_oid);
        }
        let _scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&prepared);
        let incoming = RustNativeCallRelations.incoming(&prepared, target, rich_limits(), None);
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace, finish_production_selected_sql_trace,
        };
        let _trace_scope = begin_production_selected_sql_trace(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                prepared.analyzer_store().as_ref(),
            ),
        );
        let outgoing = RustNativeCallRelations.outgoing(&prepared, caller, rich_limits(), None);
        let cost = finish_production_selected_sql_trace(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                prepared.analyzer_store().as_ref(),
            ),
        );
        let counts = [
            "SELECT CAST(input.key AS INTEGER), gap.site, gap.origin",
            "SELECT CAST(input.key AS INTEGER), transfer.kind, transfer.indirection_delta",
        ]
        .map(|prefix| {
            cost.statements
                .iter()
                .filter(|sql| sql.starts_with(prefix))
                .count()
        });
        eprintln!(
            "three outgoing calls share a late-line lowering gap: metadata statements={counts:?}"
        );
        assert_eq!(
            counts,
            [1, 1],
            "shared gap decoration must follow the scan batch"
        );
        assert_eq!(incoming.sites.len(), 3, "{incoming:?}");
        for result in [incoming, outgoing] {
            assert!(!result.cancelled && !result.truncated, "{result:?}");
            let gaps = result
                .diagnostics
                .iter()
                .flat_map(|diagnostic| &diagnostic.incomplete_reads)
                .filter_map(|read| match read.as_ref() {
                    QueryReadIncomplete::SemanticEvidenceUnavailable(detail) => {
                        Some(serde_json::from_str::<serde_json::Value>(detail).unwrap())
                    }
                    _ => None,
                })
                .filter(|detail| detail["lowering"]["path"] == "src/lib.rs")
                .collect::<Vec<_>>();
            assert!(gaps.len() >= 3, "all calls must keep their gap: {result:?}");
            for gap in gaps {
                let site = &gap["lowering"]["site"];
                assert!(
                    site.is_object(),
                    "admitted overlay gap lost its site: {gap:?}"
                );
                assert_eq!(site["path"], "src/lib.rs");
                assert_eq!(site["line"], 6);
                assert_eq!(site["column"], 8018);
                assert_eq!(site["spelling"], "Gate");
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: inherited dependency gaps performed source I/O outside the admitted call grant"
    )]
    fn native_call_gap_decoration_uses_only_scan_admitted_sources() {
        let caller_source = "mod dependency; use dependency::make;\npub struct Gate<T>(pub T);\nimpl<T> Gate<T> { pub fn try_start(&self) {} }\npub fn caller() { let gate = make(); gate.try_start(); }\n";
        let dependency_source = format!(
            "pub fn make() -> crate::Gate<(u8,)> {{ crate::Gate((1,)) }}\n{}",
            "// padding\n".repeat(20_000),
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='admitted_call_causes'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", caller_source)
            .file("src/dependency.rs", &dependency_source)
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let target = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "try_start")
            .unwrap();
        let control = RustNativeCallRelations.incoming(
            &rust,
            &target,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_source_bytes: caller_source.len() + dependency_source.len(),
                ..rich_limits()
            },
            None,
        );
        let limited = RustNativeCallRelations.incoming(
            &rust,
            &target,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_source_bytes: caller_source.len(),
                ..rich_limits()
            },
            None,
        );
        assert_eq!(limited.sites.len(), 1, "{limited:?}");
        assert!(!limited.truncated && !limited.cancelled, "{limited:?}");
        assert_eq!(limited.sites, control.sites);
        assert_eq!(limited.caller_inventory, control.caller_inventory);
        assert_eq!(limited.budget_refusals, control.budget_refusals);
        assert_eq!(
            limited
                .diagnostics
                .iter()
                .map(|item| &item.facts)
                .collect::<Vec<_>>(),
            control
                .diagnostics
                .iter()
                .map(|item| &item.facts)
                .collect::<Vec<_>>()
        );
        assert_eq!(limited.work.scanned_source_bytes, caller_source.len());
        let lowering = limited.diagnostics.iter().flat_map(|diagnostic| &diagnostic.incomplete_reads)
            .filter_map(|read| match read.as_ref() {
                brokk_bifrost_analysis::analyzer::QueryReadIncomplete::SemanticEvidenceUnavailable(detail) =>
                    Some(serde_json::from_str::<serde_json::Value>(detail).unwrap()),
                _ => None,
            }).filter(|detail| detail["lowering"]["path"] == "src/dependency.rs").collect::<Vec<_>>();
        assert!(
            !lowering.is_empty(),
            "fixture must inherit the dependency's lowering gap: {limited:?}"
        );
        assert!(
            lowering
                .iter()
                .all(|detail| detail["lowering"]["site"].is_null()),
            "{lowering:?}"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: incoming recheck chunks rerendered the same producer source evidence"
    )]
    fn native_call_shared_reads_are_reused_across_recheck_chunks() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace, finish_production_selected_sql_trace,
        };
        let count = 300;
        let source = format!(
            "use anyhow::Result; pub struct Gate; impl Gate {{ pub fn try_start(&self) {{}} }} pub fn make()->Result<Gate>{{Ok(Gate)}} pub fn caller() {{ let gate=make().unwrap(); {} }}",
            "gate.try_start();".repeat(count)
        );
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname='chunked_call_causes'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nanyhow='1'\n")
            .file("src/lib.rs", source).build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let target = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "try_start")
            .unwrap();
        let _trace_scope = begin_production_selected_sql_trace(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                rust.analyzer_store().as_ref(),
            ),
        );
        let result = RustNativeCallRelations.incoming(
            &rust,
            &target,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_candidates: 512,
                ..rich_limits()
            },
            None,
        );
        let cost = finish_production_selected_sql_trace(
            brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                rust.analyzer_store().as_ref(),
            ),
        );
        assert_eq!(result.sites.len(), count, "{result:?}");
        let reads = result
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.reason_kind.as_deref() == Some("native_call_resolution_incomplete")
            })
            .flat_map(|diagnostic| &diagnostic.incomplete_reads)
            .filter(|read| format!("{read:?}").contains("Unwrap"))
            .collect::<Vec<_>>();
        assert_eq!(reads.len(), count);
        assert!(
            reads
                .iter()
                .all(|read| read.observation() == reads[0].observation())
        );
        let counts = [
            "SELECT CAST(input.key AS INTEGER), gap.site, gap.origin",
            "SELECT CAST(input.key AS INTEGER), transfer.kind, transfer.indirection_delta",
        ]
        .map(|prefix| {
            cost.statements
                .iter()
                .filter(|sql| sql.starts_with(prefix))
                .count()
        });
        eprintln!("incoming sites={count}, metadata statements={counts:?}, one shared observation");
        assert_eq!(counts, [1, 1]);
        let next_scan = RustNativeCallRelations.incoming(
            &rust,
            &target,
            CallRelationLimits {
                receiver_budget: Default::default(),
                max_candidates: 512,
                ..rich_limits()
            },
            None,
        );
        assert_eq!(next_scan.sites, result.sites);
        let next_read = next_scan
            .diagnostics
            .iter()
            .flat_map(|diagnostic| &diagnostic.incomplete_reads)
            .find(|read| format!("{read:?}").contains("Unwrap"))
            .unwrap();
        assert_ne!(
            next_read.observation(),
            reads[0].observation(),
            "observations must not be shared across call scans"
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert!(
            RustNativeCallRelations
                .incoming(&rust, &target, rich_limits(), Some(&cancelled))
                .cancelled
        );
    }

    #[test]
    fn call_reason_pages_intern_and_render() {
        use brokk_bifrost_analysis::analyzer::QueryReadIncomplete;
        use brokk_bifrost_core::retention_budget::RetentionBudget;
        use brokk_bifrost_resolution::resolution::model::{
            ResolutionCompletion, ResolutionIncompleteReason, SemanticId,
        };
        use brokk_bifrost_store::analyzer::store::resolution_operation::native_units::SelectedCallReason;
        let budget = RetentionBudget::for_test_capacity(1024 * 1024);
        let reasons = (0..4)
            .map(|key| SelectedCallReason {
                semantic: SemanticId::local(1, key),
                named: None,
                determinism: None,
                service: None,
            })
            .collect::<Vec<_>>();
        let completion = ResolutionCompletion::Incomplete(
            reasons
                .iter()
                .map(|r| ResolutionIncompleteReason::UnsupportedSemantic(r.semantic()))
                .collect::<Vec<_>>()
                .into(),
        );
        let run = |limit| {
            let mut pages = CallReasonPages::with_page_limit(&budget, limit);
            let mut seen = Vec::new();
            let mut project = |page: &[SelectedCallReason]| {
                seen.push(page.iter().map(|r| r.semantic()).collect::<Vec<_>>());
                Ok(Some(
                    page.iter()
                        .map(|r| {
                            (
                                r.semantic(),
                                QueryReadIncomplete::SemanticEvidenceUnavailable(
                                    format!("{:?}", r.semantic()).into(),
                                ),
                            )
                        })
                        .collect(),
                ))
            };
            assert!(
                pages
                    .intern(
                        [0, 0, 1, 2, 0, 3, 1].iter().map(|i| &reasons[*i]),
                        &mut project
                    )
                    .unwrap()
            );
            assert!(pages.finish_page(&mut project).unwrap());
            drop(project);
            let reads = pages
                .completion_reads(&completion)
                .iter()
                .map(|r| format!("{:?}", r.as_ref()))
                .collect::<Vec<_>>();
            (seen, reads)
        };
        let (pages, reads) = run(2);
        assert_eq!(
            pages,
            vec![
                vec![reasons[0].semantic(), reasons[1].semantic()],
                vec![reasons[2].semantic(), reasons[3].semantic()],
                vec![]
            ]
        );
        assert_eq!(reads, run(brokk_bifrost_store::analyzer::store::resolution_operation::native_units::MAX_CALL_REASONS_PER_PROJECTION).1);
        let mut stopped = CallReasonPages::with_page_limit(&budget, 2);
        assert!(!stopped.intern(reasons.iter(), &mut |_| Ok(None)).unwrap());
        let mut stopped = CallReasonPages::with_page_limit(&budget, 2);
        assert!(!stopped.finish_page(&mut |_| Ok(None)).unwrap());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14199: incoming call diagnostics repeated producer metadata SQL per incomplete call site"
    )]
    fn native_call_reason_metadata_is_batched_across_sites() {
        use brokk_bifrost_store::analyzer::store::resolution_operation::selected_sql_trace::{
            begin_production_selected_sql_trace, finish_production_selected_sql_trace,
        };
        for sites in [1, 8] {
            let source = format!(
                "use anyhow::Result;\npub struct Gate; impl Gate {{ pub fn try_start(&self) {{}} }}\n\
                 pub fn make() -> Result<Gate> {{ Ok(Gate) }}\n\
                 pub fn caller() {{ {} }}\n",
                (0..sites)
                    .map(|index| format!(
                        "let gate_{index} = make().unwrap(); gate_{index}.try_start();"
                    ))
                    .collect::<String>()
            );
            let fixture = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", "[package]\nname='batched_call_causes'\nversion='0.1.0'\nedition='2024'\n[dependencies]\nanyhow='1'\n")
                .file("src/lib.rs", source)
                .build();
            let rust = RustAnalyzer::new(fixture.project_dyn());
            crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
            let target = rust
                .declarations(&fixture.file("src/lib.rs"))
                .into_iter()
                .find(|unit| unit.identifier() == "try_start")
                .unwrap();
            let _trace_scope = begin_production_selected_sql_trace(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    rust.analyzer_store().as_ref(),
                ),
            );
            let result = RustNativeCallRelations.incoming(&rust, &target, rich_limits(), None);
            let cost = finish_production_selected_sql_trace(
                brokk_bifrost_analysis::analyzer::store::concrete_store_for_test(
                    rust.analyzer_store().as_ref(),
                ),
            );
            assert_eq!(result.sites.len(), sites, "{result:?}");
            let incomplete = result
                .diagnostics
                .iter()
                .filter(|diagnostic| {
                    diagnostic.reason_kind.as_deref() == Some("native_call_resolution_incomplete")
                })
                .collect::<Vec<_>>();
            assert_eq!(incomplete.len(), sites, "{result:?}");
            assert!(
                incomplete
                    .iter()
                    .all(|diagnostic| diagnostic.message().contains("type_transfer(kind=unwrap")),
                "{incomplete:?}"
            );
            let selected = with_rust_selected_reverse_queries(
                &rust,
                &CancellationToken::new(),
                |queries| {
                    use brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse::{RustReverseRequest, SelectedRustReverseBatchOutcome};
                    let targets = std::slice::from_ref(&target);
                    let candidates = queries
                        .candidate_sets(targets)?
                        .expect("candidate inventory");
                    let SelectedRustReverseBatchOutcome::Ready(mut inverse) = queries
                        .selected_queries()
                        .references_to(targets, &candidates, RustReverseRequest::CallSites)?
                    else {
                        panic!("selected inverse ready")
                    };
                    let references = inverse
                        .pop()
                        .unwrap()
                        .bindings
                        .iter()
                        .map(|binding| binding.reference())
                        .collect::<Vec<_>>();
                    let answers = queries
                        .selected_queries()
                        .resolve_references(&references)?
                        .expect("point answers");
                    let mut distinct = brokk_bifrost_core::hash::HashSet::default();
                    for slot in answers {
                        let brokk_bifrost_store::analyzer::store::resolution_operation::rust_reverse::ReferenceResolution::Answered(answers) = slot else { panic!("point recheck must be admitted") };
                        for answer in answers {
                            if let brokk_bifrost_resolution::resolution::ResolutionCompletion::Incomplete(reasons) = answer.resolution.call_target_completion() {
                            for reason in reasons.iter() {
                                if let brokk_bifrost_resolution::resolution::ResolutionIncompleteReason::UnsupportedSemantic(semantic) = reason {
                                    distinct.insert(*semantic);
                                }
                            }
                        }
                        }
                    }
                    Ok(distinct)
                },
            );
            let RustSelectedReverseOutcome::Ready(distinct) = selected else {
                panic!("{selected:?}")
            };
            assert_eq!(
                distinct.len(),
                sites,
                "each unwrap site must retain its own producer cause: {distinct:?}"
            );
            let counts = [
                "SELECT CAST(input.key AS INTEGER), gap.site, gap.origin",
                "SELECT CAST(input.key AS INTEGER), transfer.kind, transfer.indirection_delta",
            ]
            .map(|prefix| {
                cost.statements
                    .iter()
                    .filter(|sql| sql.starts_with(prefix))
                    .count()
            });
            eprintln!("call sites={sites}, diagnostic metadata statements={counts:?}");
            assert_eq!(
                counts,
                [1, 1],
                "metadata SQL must follow the batch, not sites"
            );
        }
    }

    #[test]
    fn rich_incoming_completes_proven_bindings_without_argument_or_receiver_semantics() {
        use brokk_bifrost_resolution::resolution::fact_resolution::reset_selected_fact_operation_construction_count_for_test;

        use brokk_bifrost_resolution::resolution::fact_resolution::selected_fact_operation_construction_count_for_test;
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"rich_calls\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                // The attributed argument keeps call applicability open while
                // the generic callee binding remains exact.
                concat!(
                    "pub async fn delayed() -> usize { 1 }\n",
                    "pub fn generic<T>(value: T) -> T { value }\n",
                    "pub fn caller() { delayed(); generic(#[cfg(any())] 1); let value = delayed; }\n",
                ),
            )
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let targets = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .filter(|unit| matches!(unit.identifier(), "delayed" | "generic"))
            .collect::<Vec<_>>();
        assert_eq!(targets.len(), 2);
        // Observe the thread-local demand counter on the same sole worker
        // that dispatches and confirms the reverse query.
        let (selected, construction_count) = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .unwrap()
            .install(|| {
                reset_selected_fact_operation_construction_count_for_test();
                let selected = with_rust_selected_reverse_queries(
                    &rust,
                    &CancellationToken::new(),
                    |queries| {
                        let bindings = queries.inverse_for(&targets)?.expect("binding rows");
                        assert!(
                            bindings
                                .iter()
                                .flat_map(|row| &row.edges)
                                .all(|edge| edge.proof == UsageProof::Proven)
                        );
                        queries.incoming_calls_for(&targets, rich_limits())
                    },
                );
                (
                    selected,
                    selected_fact_operation_construction_count_for_test(),
                )
            });
        let RustSelectedReverseOutcome::Ready(Some(results)) = selected else {
            panic!("rich incoming result must be ready: {selected:?}");
        };
        // Proven callee bindings need no semantic point operation for their
        // arguments or receivers, leaving four reverse-confirmation operations.
        assert_eq!(
            construction_count, 4,
            "reverse confirmation constructs one fact operation per candidate blob"
        );
        assert_eq!(results.len(), 2);
        for result in results {
            assert_eq!(
                result.sites.len(),
                1,
                "non-call references are omitted: {result:?}"
            );
            assert_eq!(result.sites[0].proof, UsageProof::Proven, "{result:?}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .all(|diagnostic| diagnostic.reason_kind.as_deref()
                        != Some("native_call_resolution_incomplete")),
                "a proven incoming binding must not inherit argument or receiver gaps: {result:?}"
            );
            assert!(!result.truncated, "{result:?}");
        }

        let caller = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "caller")
            .expect("caller declaration");
        let outgoing = {
            let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&rust);
            let outgoing = crate::analyzer::rust::native_outgoing::outgoing(
                &rust,
                &caller,
                rich_limits(),
                Default::default(),
                &CancellationToken::new(),
            );
            assert!(scope.store_error().is_none(), "{outgoing:?}");
            outgoing
        };
        assert!(
            !outgoing.cancelled && !outgoing.truncated && outgoing.budget_refusals.is_empty(),
            "{outgoing:?}"
        );
        assert_eq!(outgoing.work.examined_candidates, 2, "{outgoing:?}");
        assert!(
            outgoing.diagnostics.is_empty(),
            "outgoing call edges must not inherit return or argument type projections or fail with a store error: {outgoing:?}"
        );
        assert_eq!(outgoing.sites.len(), 2, "{outgoing:?}");
        assert_eq!(
            outgoing
                .sites
                .iter()
                .map(|site| site.callee.identifier())
                .collect::<Vec<_>>(),
            ["delayed", "generic"],
            "{outgoing:?}"
        );
        assert!(
            outgoing
                .sites
                .iter()
                .all(|site| site.caller == caller && site.proof == UsageProof::Proven),
            "{outgoing:?}"
        );
    }

    #[test]
    fn rich_incoming_keeps_ambiguity_limits_and_terminal_publication_laws() {
        let (fixture, rust) = fixture();
        let declarations = rust.declarations(&fixture.file("src/lib.rs"));
        let target = declarations
            .iter()
            .find(|unit| unit.identifier() == "target" && unit.owner_identifier() == Some("left"))
            .expect("ambiguous target");
        let method = declarations
            .iter()
            .find(|unit| unit.identifier() == "method")
            .expect("method");
        let selected = with_rust_selected_reverse_queries(
            &rust,
            &CancellationToken::new(),
            |queries| {
                let ambiguous = queries
                    .incoming_calls_for(std::slice::from_ref(target), rich_limits())?
                    .expect("ambiguous call");
                let bounded = queries
                    .incoming_calls_for(
                        std::slice::from_ref(method),
                        brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
            receiver_budget: Default::default(),
                            max_candidates: 1,
                            ..rich_limits()
                        },
                    )?
                    .expect("bounded calls");
                let empty = queries
                    .incoming_calls_for(
                        std::slice::from_ref(method),
                        brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
            receiver_budget: Default::default(),
                            max_files: 0,
                            ..rich_limits()
                        },
                    )?
                    .expect("bounded empty calls");
                let omitted = queries
                    .incoming_calls_for(
                        std::slice::from_ref(method),
                        brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
            receiver_budget: Default::default(),
                            max_candidates: 0,
                            ..rich_limits()
                        },
                    )?
                    .expect("zero target arm budget");
                Ok((ambiguous, bounded, empty, omitted))
            },
        );
        let RustSelectedReverseOutcome::Ready((ambiguous, bounded, empty, omitted)) = selected
        else {
            panic!("rich incoming result must be ready: {selected:?}");
        };
        assert_eq!(ambiguous[0].sites.len(), 1, "{ambiguous:?}");
        assert_eq!(ambiguous[0].sites[0].proof, UsageProof::Unproven);
        assert!(
            ambiguous[0]
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == CallRelationDiagnosticCode::TargetsAmbiguous)
        );
        assert_eq!(bounded[0].sites.len(), 1, "{bounded:?}");
        assert!(bounded[0].truncated);
        assert_eq!(bounded[0].work.examined_candidates, 1);
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_candidates: 1,
            ..rich_limits()
        };
        assert!(
            bounded[0].diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CallRelationDiagnosticCode::BudgetExhausted
                    && matches!(&diagnostic.facts.payload,
                        CallRelationDiagnosticPayload::RustIncomingBudget { limits: actual }
                            if *actual == limits)
                    && diagnostic.message().contains("limits(max_files=")
            }),
            "{bounded:?}"
        );
        assert!(empty[0].sites.is_empty());
        assert!(empty[0].truncated);
        assert!(omitted[0].sites.is_empty());
        assert!(omitted[0].truncated);
        assert_eq!(omitted[0].work.examined_candidates, 0);

        let cancellation = CancellationToken::new();
        let cancelled = with_rust_selected_reverse_queries(&rust, &cancellation, |queries| {
            let staged = queries
                .incoming_calls_for(std::slice::from_ref(method), rich_limits())?
                .expect("staged calls");
            assert_eq!(staged[0].sites.len(), 2);
            cancellation.cancel();
            Ok(staged)
        });
        assert!(
            matches!(cancelled, RustSelectedReverseOutcome::Cancelled),
            "{cancelled:?}"
        );
        let unavailable =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::new(), |queries| {
                let staged = queries
                    .incoming_calls_for(std::slice::from_ref(method), rich_limits())?
                    .expect("staged calls");
                assert!(
                    queries
                        .incoming_calls_for(
                            &[CodeUnit::file_scope(fixture.file("src/lib.rs"))],
                            rich_limits()
                        )?
                        .is_none()
                );
                Ok(staged)
            });
        assert!(
            matches!(unavailable, RustSelectedReverseOutcome::Unavailable(_)),
            "{unavailable:?}"
        );
    }

    #[test]
    fn caller_inventory_empty_cancelled_and_truncated() {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"inventory\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file(
                "src/lib.rs",
                "pub fn unused() {} pub fn target() {} pub fn caller() { target(); }",
            )
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        let declarations = rust.declarations(&fixture.file("src/lib.rs"));
        let unused = declarations
            .iter()
            .find(|u| u.identifier() == "unused")
            .unwrap();
        let target = declarations
            .iter()
            .find(|u| u.identifier() == "target")
            .unwrap();
        let query = |target, limits, token: &CancellationToken| {
            RustNativeCallRelations.incoming(&rust, target, limits, Some(token))
        };
        let empty = query(unused, rich_limits(), &CancellationToken::default());
        assert!(empty.sites.is_empty(), "{empty:?}");
        assert_eq!(
            empty.caller_inventory,
            CallerInventoryCoverage::Complete,
            "{empty:?}"
        );
        let uncovered = CodeUnit::new(
            fixture.file("src/missing.rs"),
            brokk_bifrost_core::analyzer::model::CodeUnitType::Function,
            "",
            "removed",
        );
        assert_eq!(
            query(&uncovered, rich_limits(), &CancellationToken::default()).caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            query(target, rich_limits(), &cancelled).caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
        let mut limits = rich_limits();
        limits.max_candidates = 0;
        assert_eq!(
            query(target, limits, &CancellationToken::default()).caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
    }

    #[test]
    fn rust_incoming_work_is_bounded_to_target_candidates_and_matches_selected_result() {
        let mut project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"native_call_admission\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source());
        for index in 0..8 {
            project = project.file(
                format!("src/unrelated_{index}.rs"),
                format!("pub fn unrelated_{index}() {{}}\n"),
            );
        }
        let fixture = project.build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);

        let target = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "target" && unit.owner_identifier() == Some("left"))
            .expect("left target declaration");
        let limits = brokk_bifrost_analysis::analyzer::usages::call_relations::CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: 4,
            max_source_bytes: 64 * 1024,
            max_candidates: 64,
        };
        let expected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::new(), |queries| {
                let mut results = queries
                    .incoming_calls_for(std::slice::from_ref(&target), limits)?
                    .expect("selected incoming result");
                assert_eq!(results.len(), 1);
                Ok(results.pop().expect("one target result"))
            });
        let RustSelectedReverseOutcome::Ready(expected) = expected else {
            panic!("selected incoming query must be ready: {expected:?}");
        };

        let actual = RustNativeCallRelations.incoming(&rust, &target, limits, None);
        assert_eq!(actual.sites, expected.sites);
        assert_eq!(actual.diagnostics, expected.diagnostics);
        assert_eq!(actual.truncated, expected.truncated);
        assert_eq!(actual.cancelled, expected.cancelled);
        assert_eq!(actual.proof_authority, expected.proof_authority);
        assert_eq!(
            RustNativeCallRelations.proof_authority(),
            UsageProofAuthority::Native
        );
        assert_eq!(actual.sites.len(), 1);
        assert_eq!(actual.sites[0].proof, UsageProof::Unproven);
        assert!(
            actual.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CallRelationDiagnosticCode::TargetsAmbiguous
            })
        );
        assert_eq!(
            actual.work.scanned_files, 1,
            "only the selected edge file is scanned"
        );
        assert_eq!(
            actual.work.scanned_source_bytes,
            source().len(),
            "unrelated Rust source bytes are not charged"
        );
        assert_eq!(
            actual.work.examined_candidates,
            expected.work.examined_candidates
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8388: composed taint trusted a native Rust reverse inventory that missed callers through a function value"
    )]
    fn caller_inventory_function_value_escape() {
        // Every way Rust names a fn item or associated fn as a value. Each
        // escaping target can be called through that value from sites the
        // selected inverse never enumerates; the direct-call control cannot.
        let (fixture, rust) = inline_source_project(
            "escaped_callers",
            concat!(
                "pub fn target() {}\n",
                "pub fn mapped(value: u8) -> u8 { value }\n",
                "pub fn pointer() {}\n",
                "pub fn shorthand() {}\n",
                "pub fn field_value() {}\n",
                "pub fn generic<T>() {}\n",
                "pub fn captured() {}\n",
                "pub fn direct() {}\n",
                "pub struct Holder { pub shorthand: fn(), pub handler: fn() }\n",
                "pub struct Service;\n",
                "impl Service { pub fn associated() {} }\n",
                "pub trait Hook { fn hooked(); }\n",
                "impl Hook for Service { fn hooked() {} }\n",
                "pub fn invoke(f: fn()) { f(); }\n",
                "pub fn caller() -> impl Fn() -> fn() {\n",
                "    let f = target; f(); invoke(target);\n",
                "    let _ = [1u8].iter().copied().map(mapped).count();\n",
                "    let p: fn() = pointer; p();\n",
                "    let _ = Holder { shorthand, handler: field_value };\n",
                "    let a: fn() = Service::associated; a();\n",
                "    let h: fn() = <Service as Hook>::hooked; h();\n",
                "    let g: fn() = generic::<u8>; g();\n",
                "    direct();\n",
                "    move || captured\n",
                "}\n",
            ),
        );
        let declarations = rust.declarations(&fixture.file("src/lib.rs"));
        let mut actual = Vec::new();
        for name in [
            "target",
            "mapped",
            "pointer",
            "shorthand",
            "field_value",
            "associated",
            "hooked",
            "generic",
            "captured",
            "direct",
        ] {
            let target = declarations
                .iter()
                .find(|unit| unit.identifier() == name && !unit.is_field())
                .unwrap_or_else(|| panic!("{name} declaration: {declarations:?}"));
            let result = RustNativeCallRelations.incoming(&rust, target, rich_limits(), None);
            actual.push((name, result.caller_inventory));
        }
        let expected = actual
            .iter()
            .map(|(name, _)| {
                let coverage = if *name == "direct" {
                    CallerInventoryCoverage::Complete
                } else {
                    CallerInventoryCoverage::Incomplete
                };
                (*name, coverage)
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#8457: a Rust trait-impl member kept a Complete caller inventory while std, operators and loops call it"
    )]
    fn caller_inventory_trait_implementation_dispatch() {
        let (fixture, rust) = inline_source_project(
            "trait_dispatch_callers",
            concat!(
                "use std::fmt;\n",
                "pub struct X;\n",
                "impl fmt::Display for X { fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result { Ok(()) } }\n",
                "pub fn show(x: &X) -> String { format!(\"{x}\") }\n",
                "pub struct Y;\n",
                "impl Iterator for Y { type Item = (); fn next(&mut self) -> Option<()> { None } }\n",
                "pub fn walk(y: Y) { for _ in y {} }\n",
                "pub struct Z;\n",
                "impl Drop for Z { fn drop(&mut self) {} }\n",
                "pub fn scope() { let _z = Z; }\n",
                "pub trait T { fn m(&self); }\n",
                "pub struct W;\n",
                "impl T for W { fn m(&self) {} }\n",
                "pub fn via_dyn(w: &W) { let d: &dyn T = w; d.m(); }\n",
                // A trait impl produced by a macro has no selected definition,
                // so its inventory is already incomplete before the hook runs.
                "pub struct M;\n",
                "macro_rules! make_display { ($item:item) => { $item }; }\n",
                "make_display! { impl fmt::Display for M { fn fmt(&self, _: &mut fmt::Formatter<'_>) -> fmt::Result { Ok(()) } } }\n",
                "pub struct Service;\n",
                "impl Service { pub fn inherent(&self) {} }\n",
                "pub fn direct(s: &Service) { s.inherent(); }\n",
            ),
        );
        let declarations = rust.declarations(&fixture.file("src/lib.rs"));
        let mut actual = Vec::new();
        for (name, owner) in [
            ("fmt", "X"),
            ("next", "Y"),
            ("drop", "Z"),
            ("m", "W"),
            ("fmt", "M"),
            ("inherent", "Service"),
        ] {
            let target = declarations
                .iter()
                .find(|unit| unit.identifier() == name && unit.owner_identifier() == Some(owner))
                .unwrap_or_else(|| panic!("{owner}::{name} declaration: {declarations:?}"));
            let result = RustNativeCallRelations.incoming(&rust, target, rich_limits(), None);
            actual.push((owner, result.caller_inventory));
        }
        assert_eq!(
            actual,
            vec![
                ("X", CallerInventoryCoverage::Incomplete),
                ("Y", CallerInventoryCoverage::Incomplete),
                ("Z", CallerInventoryCoverage::Incomplete),
                ("W", CallerInventoryCoverage::Incomplete),
                ("M", CallerInventoryCoverage::Incomplete),
                ("Service", CallerInventoryCoverage::Complete),
            ]
        );
    }

    fn macro_frontier_fixture(
        source: &str,
    ) -> (crate::inline_project::BuiltInlineTestProject, RustAnalyzer) {
        let fixture = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"frontier\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let rust = RustAnalyzer::new(fixture.project_dyn());
        crate::analyzer::rust::test_support::prepare_rust_for_test(&rust);
        (fixture, rust)
    }

    fn target_unit(
        fixture: &crate::inline_project::BuiltInlineTestProject,
        rust: &RustAnalyzer,
    ) -> CodeUnit {
        rust.declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| unit.identifier() == "target")
            .expect("target declaration")
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13612: prefix bang and standalone env!/concat! in an expression macro kept the reverse inventory open"
    )]
    fn prefix_bang_and_standalone_env_do_not_open_the_inventory() {
        let (fixture, rust) = macro_frontier_fixture(concat!(
            "pub fn target() {}\n",
            "pub fn flag() -> bool { true }\n",
            "pub fn caller_a() { if !flag() { target(); } }\n",
            "pub fn caller_b() { target(); }\n",
            "pub fn wait(done: bool) {\n",
            "    tokio::select! { _ = work(), if !done => { let _ = !done; } }\n",
            "    let _ = serde_json::json!({\"timed_out\": !done, \"home\": env!(\"HOME\")});\n",
            "    tracing::info!(\"{}\", concat!(\"a\", \"b\"));\n",
            "}\n",
        ));
        let target = target_unit(&fixture, &rust);
        let result = RustNativeCallRelations.incoming(&rust, &target, rich_limits(), None);
        let mut callers = result
            .sites
            .iter()
            .map(|site| site.caller.identifier().to_owned())
            .collect::<Vec<_>>();
        callers.sort();
        assert_eq!(callers, ["caller_a", "caller_b"], "{result:?}");
        assert_eq!(
            result.caller_inventory,
            CallerInventoryCoverage::Complete,
            "{result:?}"
        );
        let selected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::default(), |queries| {
                queries.inverse_for(std::slice::from_ref(&target))
            });
        let RustSelectedReverseOutcome::Ready(Some(rows)) = selected else {
            panic!("selected reverse rows must be ready: {selected:?}");
        };
        assert_eq!(rows[0].completeness, EdgeCompleteness::Complete, "{rows:?}");
    }

    #[test]
    fn metavariable_bang_stays_open() {
        let (fixture, rust) = macro_frontier_fixture(concat!(
            "pub fn target() {}\n",
            "pub fn caller() { target(); }\n",
            // A metavariable names whatever the caller substitutes, so a bang
            // after one cannot be bounded by the input tokens.
            "pub fn run() { other::run! { x => $m!() } }\n",
        ));
        let target = target_unit(&fixture, &rust);
        let selected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::default(), |queries| {
                queries.inverse_for(std::slice::from_ref(&target))
            });
        let RustSelectedReverseOutcome::Ready(Some(rows)) = selected else {
            panic!("selected reverse rows must be ready: {selected:?}");
        };
        assert!(!rows[0].completeness.is_complete(), "{rows:?}");
    }

    #[test]
    fn include_of_env_names_its_open_site_in_edge_and_call_relation_result() {
        let source = concat!(
            "pub fn target() {}\n",
            "pub fn caller() { target(); }\n",
            "pub fn generated() {\n",
            "    let _ = !true;\n",
            "    wrapper::run! { x => include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\")) }\n",
            "}\n",
        );
        let (fixture, rust) = macro_frontier_fixture(source);
        let target = target_unit(&fixture, &rust);
        let selected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::default(), |queries| {
                queries.inverse_for(std::slice::from_ref(&target))
            });
        let RustSelectedReverseOutcome::Ready(Some(rows)) = selected else {
            panic!("selected reverse rows must be ready: {selected:?}");
        };
        let EdgeCompleteness::Incomplete { reasons } = &rows[0].completeness else {
            panic!("an include! argument must keep the inventory open: {rows:?}");
        };
        let site = reasons
            .iter()
            .find_map(|reason| match reason {
                EdgeIncompleteReason::InverseIndexOpenSite(site) => Some(site),
                _ => None,
            })
            .unwrap_or_else(|| panic!("no typed open site in {reasons:?}"));
        assert_eq!(site.file, "src/lib.rs");
        assert_eq!(site.line, 5);
        assert_eq!(site.macro_name.as_deref(), Some("wrapper::run"));
        assert_eq!(site.reason_kind, "unsupported_expression");
        assert!(reasons.contains(&EdgeIncompleteReason::InverseIndexResolutionIncomplete));

        let result = RustNativeCallRelations.incoming(&rust, &target, rich_limits(), None);
        assert_eq!(result.caller_inventory, CallerInventoryCoverage::Incomplete);
        let message = result
            .diagnostics
            .iter()
            .map(CallRelationDiagnostic::message)
            .find(|message| message.contains("inverse_index_open_site"))
            .unwrap_or_else(|| panic!("no open-site diagnostic: {result:?}"));
        assert!(
            message.contains("src/lib.rs")
                && message.contains("line=5")
                && message.contains("wrapper::run")
                && message.contains("unsupported_expression"),
            "{message}"
        );
        assert!(result.diagnostics.iter().any(|diagnostic| {
            diagnostic.reason_kind.as_deref() == Some("inverse_index_open_site")
        }));
    }

    #[test]
    fn item_include_of_env_names_its_open_site() {
        let (fixture, rust) = macro_frontier_fixture(concat!(
            "pub fn target() {}\n",
            "pub fn caller() { target(); }\n",
            "include!(concat!(env!(\"OUT_DIR\"), \"/generated.rs\"));\n",
        ));
        let target = target_unit(&fixture, &rust);
        let result = RustNativeCallRelations.incoming(&rust, &target, rich_limits(), None);
        assert_eq!(result.caller_inventory, CallerInventoryCoverage::Incomplete);
        let message = result
            .diagnostics
            .iter()
            .map(CallRelationDiagnostic::message)
            .find(|message| message.contains("inverse_index_open_site"))
            .unwrap_or_else(|| panic!("no open-site diagnostic: {result:?}"));
        assert!(
            message.contains("file=\"src/lib.rs\"")
                && message.contains("line=3")
                && message.contains("macro_name=\"include\""),
            "{message}"
        );
    }

    fn source() -> &'static str {
        concat!(
            "mod left { pub fn target(value: usize) {} }\n",
            "mod right { pub fn target(value: usize) {} }\n",
            "use left::*;\n",
            "use right::*;\n",
            "pub struct Service;\n",
            "impl Service { pub fn method(&self, value: usize) {} }\n",
            "pub fn free(value: usize) {}\n",
            "pub fn caller(service: Service) {\n",
            "    free(1);\n",
            "    service.method(2);\n",
            "    service.method(3);\n",
            "    target(4);\n",
            "    let value = free;\n",
            "    let _ = value;\n",
            "}\n",
        )
    }

    #[track_caller]
    fn fixture() -> (crate::inline_project::BuiltInlineTestProject, RustAnalyzer) {
        inline_source_project("native_call_projection", source())
    }

    #[test]
    fn projection_keeps_incomplete_diagnostics_and_discards_cancelled_prefix() {
        let (fixture, rust) = fixture();
        let method = rust
            .declarations(&fixture.file("src/lib.rs"))
            .into_iter()
            .find(|unit| {
                unit.identifier() == "method" && unit.owner_identifier() == Some("Service")
            })
            .expect("inherent method declaration");
        // Keep every projection inside the selected operation so its facts
        // and rows share the operation's finalized source authority.
        let selected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::default(), |queries| {
                let mut rows = queries
                    .inverse_for(std::slice::from_ref(&method))?
                    .expect("method reverse row");
                let mut incomplete = rows.pop().expect("method reverse row");
                incomplete.completeness = EdgeCompleteness::Incomplete {
                    reasons: vec![EdgeIncompleteReason::InverseIndexResolutionIncomplete],
                };
                let projected = project_rust_call_relation(
                    &rust,
                    queries,
                    &method,
                    &incomplete,
                    &CancellationToken::default(),
                );

                let mut missing_owner = incomplete.clone();
                missing_owner.edges[0].site.enclosing = None;
                let missing_owner_projected = project_rust_call_relation(
                    &rust,
                    queries,
                    &method,
                    &missing_owner,
                    &CancellationToken::default(),
                );

                // Cancel at every check in turn, so the test does not depend on
                // how often the projector polls: entry, mid-prefix and late.
                let mut cancelled_runs = Vec::new();
                let mut completed = None;
                for checks in 1..=256 {
                    let token = CancellationToken::cancel_after_checks_for_test(checks);
                    let result =
                        project_rust_call_relation(&rust, queries, &method, &incomplete, &token);
                    if !result.cancelled {
                        completed = Some(checks);
                        break;
                    }
                    cancelled_runs.push((checks, result));
                }
                assert!(completed.is_some(), "projection never completed");
                Ok((projected, missing_owner_projected, cancelled_runs))
            });
        let RustSelectedReverseOutcome::Ready((projected, missing_owner_projected, cancelled_runs)) =
            selected
        else {
            panic!("selected reverse rows must be ready: {selected:?}");
        };
        assert_eq!(
            projected.sites.len(),
            2,
            "known rows remain visible: {projected:?}"
        );
        assert_eq!(
            projected.caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
        assert!(!projected.truncated);
        assert!(projected.diagnostics.iter().any(|diagnostic| {
            diagnostic.reason_kind.as_deref() == Some("inverse_index_resolution_incomplete")
        }));

        assert!(
            missing_owner_projected
                .diagnostics
                .iter()
                .any(|diagnostic| {
                    diagnostic.reason_kind.as_deref() == Some("enclosing_caller_unavailable")
                })
        );

        // The edge loop checks once per row, so with two rows at least one
        // run cancels after a projected prefix.
        assert!(
            cancelled_runs.len() >= 2,
            "no cancellation after a projected prefix: {cancelled_runs:?}"
        );
        for (checks, cancelled) in &cancelled_runs {
            assert!(cancelled.cancelled, "after {checks} checks: {cancelled:?}");
            assert!(
                cancelled.sites.is_empty(),
                "cancelled projection published a prefix after {checks} checks: {cancelled:?}"
            );
            assert_eq!(
                cancelled.caller_inventory,
                CallerInventoryCoverage::Incomplete,
                "after {checks} checks"
            );
            assert!(!cancelled.truncated, "after {checks} checks");
        }
    }

    #[test]
    fn selected_reverse_rows_project_free_member_and_ambiguous_calls() {
        let (fixture, rust) = fixture();
        let declarations = rust.declarations(&fixture.file("src/lib.rs"));
        let free = declarations
            .iter()
            .find(|unit| unit.identifier() == "free")
            .cloned()
            .expect("free target declaration");
        let method = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "method" && unit.owner_identifier() == Some("Service")
            })
            .cloned()
            .expect("inherent method declaration");
        let left_target = declarations
            .iter()
            .find(|unit| unit.identifier() == "target" && unit.owner_identifier() == Some("left"))
            .cloned()
            .expect("left wildcard target declaration");
        let caller = declarations
            .iter()
            .find(|unit| unit.identifier() == "caller")
            .cloned()
            .expect("caller declaration");

        // Keep shape projection inside the selected operation. Its structural
        // facts must come from the same finalized source authority as rows.
        let selected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::default(), |queries| {
                let rows = queries
                    .inverse_for(&[free.clone(), method.clone(), left_target.clone()])?
                    .expect("selected target rows");
                assert_eq!(rows.len(), 3, "{rows:?}");
                assert!(
                    rows.iter()
                        .all(|row| row.provenance == EdgeProvenance::Inverse)
                );

                let row_for = |target: &CodeUnit| {
                    rows.iter()
                        .find(|row| row.edges.iter().any(|edge| edge.target == *target))
                        .expect("selected target row")
                };
                let free_result = project_rust_call_relation(
                    &rust,
                    queries,
                    &free,
                    row_for(&free),
                    &CancellationToken::default(),
                );
                let method_result = project_rust_call_relation(
                    &rust,
                    queries,
                    &method,
                    row_for(&method),
                    &CancellationToken::default(),
                );
                let mut exhaustive_ambiguous = row_for(&left_target).clone();
                exhaustive_ambiguous.completeness = EdgeCompleteness::Complete;
                let ambiguous_result = project_rust_call_relation(
                    &rust,
                    queries,
                    &left_target,
                    &exhaustive_ambiguous,
                    &CancellationToken::default(),
                );
                let mut non_call = row_for(&free).clone();
                let value_reference_start = source()
                    .find("let value = free;")
                    .expect("value-reference fixture")
                    + "let value = ".len();
                let edge = non_call
                    .edges
                    .iter_mut()
                    .find(|edge| edge.site.range.start_byte == value_reference_start)
                    .expect("selected non-call value reference");
                edge.site.enclosing = None;
                let non_call_result = project_rust_call_relation(
                    &rust,
                    queries,
                    &free,
                    &non_call,
                    &CancellationToken::default(),
                );
                Ok((
                    free_result,
                    method_result,
                    ambiguous_result,
                    non_call_result,
                ))
            });
        let RustSelectedReverseOutcome::Ready((
            free_result,
            method_result,
            ambiguous_result,
            non_call_result,
        )) = selected
        else {
            panic!("selected reverse rows must be ready: {selected:?}");
        };
        assert_eq!(free_result.sites.len(), 1, "{free_result:?}");
        let free_site = &free_result.sites[0];
        assert_eq!(free_site.caller, caller);
        assert_eq!(free_site.callee, free);
        assert_eq!(free_site.kind, CallSyntaxKind::Function);
        assert_eq!(free_site.proof, UsageProof::Proven);
        let source = source();
        assert_eq!(
            &source[free_site.range.start_byte..free_site.range.end_byte],
            "free(1)"
        );
        assert_eq!(free_site.arguments.len(), 1);
        assert_eq!(
            &source[free_site.arguments[0].range.start_byte..free_site.arguments[0].range.end_byte],
            "1"
        );

        assert_eq!(method_result.sites.len(), 2, "{method_result:?}");
        for (site, argument) in method_result.sites.iter().zip(["2", "3"]) {
            assert_eq!(site.caller, caller);
            assert_eq!(site.callee, method);
            assert_eq!(site.kind, CallSyntaxKind::Method);
            assert_eq!(site.proof, UsageProof::Proven);
            let receiver = site.receiver.expect("method receiver");
            assert_eq!(&source[receiver.start_byte..receiver.end_byte], "service");
            assert_eq!(site.arguments.len(), 1);
            assert_eq!(
                &source[site.arguments[0].range.start_byte..site.arguments[0].range.end_byte],
                argument
            );
        }

        assert_eq!(
            ambiguous_result.caller_inventory,
            CallerInventoryCoverage::Complete
        );
        assert_eq!(ambiguous_result.sites.len(), 1, "{ambiguous_result:?}");
        assert_eq!(ambiguous_result.sites[0].proof, UsageProof::Unproven);
        assert_eq!(ambiguous_result.sites[0].caller, caller);
        assert_eq!(
            free_result.caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
        assert_eq!(
            non_call_result.caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
        assert_eq!(
            method_result.caller_inventory,
            CallerInventoryCoverage::Complete
        );
        assert_eq!(non_call_result.sites, free_result.sites);
        assert!(!non_call_result.diagnostics.iter().any(|diagnostic| {
            diagnostic.reason_kind.as_deref() == Some("enclosing_caller_unavailable")
        }));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15441: Rust callers must not match external unindexed receivers onto local methods by name while keeping inventory incomplete"
    )]
    fn external_unindexed_receivers_do_not_match_local_method_and_keep_inventory_incomplete() {
        use brokk_bifrost_analysis::analyzer::QueryScope;
        use brokk_bifrost_analysis::inline_project::InlineTestProject;
        use brokk_bifrost_core::analyzer::Language;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                r#"[package]
name = "hel"
version = "0.1.0"
edition = "2021"

[dependencies]
rusqlite = "0.31"
anyhow = "1"
"#,
            )
            .file(
                "src/lib.rs",
                r#"use rusqlite::{Connection, Transaction};
use std::sync::Arc;

pub struct DatabaseWriter;

impl DatabaseWriter {
    pub fn execute(&self, sql: &str, params: &[&str]) -> usize {
        let _ = (sql, params);
        0
    }
}

pub struct Holder {
    pub conn: Connection,
}

fn open_reader_strict() -> Connection {
    Connection::open_in_memory().unwrap()
}

fn open_reader_strict_result() -> anyhow::Result<Connection> {
    Ok(Connection::open_in_memory()?)
}

fn std_result_writer() -> std::result::Result<DatabaseWriter, anyhow::Error> {
    Ok(DatabaseWriter)
}

fn anyhow_result_writer() -> anyhow::Result<DatabaseWriter> {
    Ok(DatabaseWriter)
}

pub fn real_direct_caller(writer: &DatabaseWriter) -> usize {
    writer.execute("SELECT 1", &[])
}

pub fn real_arc_caller(writer: &Arc<DatabaseWriter>) -> usize {
    writer.execute("SELECT 1", &[])
}

pub fn real_box_caller(writer: &Box<DatabaseWriter>) -> usize {
    writer.execute("SELECT 1", &[])
}

pub fn real_arc_new_caller() -> usize {
    let writer = std::sync::Arc::new(DatabaseWriter);
    writer.execute("SELECT 1", &[])
}

pub fn real_box_new_caller() -> usize {
    let writer = Box::new(DatabaseWriter);
    writer.execute("SELECT 1", &[])
}

pub fn real_std_result_caller() -> std::result::Result<usize, anyhow::Error> {
    Ok(std_result_writer()?.execute("SELECT 1", &[]))
}

pub fn real_anyhow_result_caller() -> anyhow::Result<usize> {
    Ok(anyhow_result_writer()?.execute("SELECT 1", &[]))
}

pub fn external_param_tx(tx: &Transaction<'_>) {
    let _ = tx.execute("INSERT INTO t VALUES (1)", []);
}

pub fn external_param_conn(conn: &Connection) {
    let _ = conn.execute("CREATE TABLE t (x INT)", []);
}

pub fn external_local_from_ctor() {
    let conn = Connection::open_in_memory().unwrap();
    let _ = conn.execute("CREATE TABLE t (x INT)", []);
}

pub fn external_local_from_method(conn: &mut Connection) {
    let tx = conn.transaction().unwrap();
    let _ = tx.execute("UPDATE t SET x = 2", []);
}

pub fn external_chained_return() {
    let _ = open_reader_strict().execute("CREATE TABLE forbidden(v INT)", []);
}

pub fn external_chained_result_return() -> anyhow::Result<()> {
    open_reader_strict_result()?.execute("CREATE TABLE forbidden(v INT)", [])?;
    Ok(())
}

pub fn external_struct_field(holder: &Holder) {
    let _ = holder.conn.execute("DELETE FROM t", []);
}

pub mod qualified_external {
    use anyhow::Result;
    use std::path::Path;

    fn open_conn(_path: &Path) -> Result<rusqlite::Connection> {
        Ok(rusqlite::Connection::open_in_memory()?)
    }

    pub fn external_qualified_ctor_without_use() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let _ = conn.execute("CREATE TABLE t (x INT)", []);
    }

    pub fn external_try_tx_with_std_path(path: &Path) -> Result<()> {
        let mut conn = open_conn(path)?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM workspaces WHERE id = ?1", [])?;
        Ok(())
    }
}

pub fn bare_generic_caller<T>(x: &T) {
    let _ = x.execute("GENERIC", &[]);
}

pub mod trait_ext {
    use rusqlite::Connection;

    pub trait LocalExt {
        fn local_ext_only(&self, sql: &str, params: &[&str]) -> usize;
    }

    impl LocalExt for Connection {
        fn local_ext_only(&self, sql: &str, params: &[&str]) -> usize {
            let _ = (sql, params);
            0
        }
    }

    pub trait LocalExtUnresolved {
        fn local_ext_unresolved_only(&self, sql: &str, params: &[&str]) -> usize;
    }

    impl LocalExtUnresolved for Connection {
        fn local_ext_unresolved_only(&self, sql: &str, params: &[&str]) -> usize {
            let _ = (sql, params);
            0
        }
    }

    pub trait BlanketExt {
        fn blanket_ext_only(&self, sql: &str, params: &[&str]) -> usize;
    }

    impl<T> BlanketExt for T {
        fn blanket_ext_only(&self, sql: &str, params: &[&str]) -> usize {
            let _ = (sql, params);
            0
        }
    }

    pub fn call_local_trait_on_external(conn: &Connection) -> usize {
        conn.local_ext_only("SELECT 2", &[])
    }

    pub fn call_local_trait_on_untyped_external() -> usize {
        let conn = Connection::open_in_memory().unwrap();
        conn.local_ext_unresolved_only("SELECT 4", &[])
    }

    pub fn call_blanket_trait_on_external(conn: &Connection) -> usize {
        conn.blanket_ext_only("SELECT 3", &[])
    }
}
"#,
            )
            .build();
        let (_workspace, rust) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let file = project.file("src/lib.rs");
        let declarations = rust.declarations(&file);
        let execute = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "execute" && unit.owner_identifier() == Some("DatabaseWriter")
            })
            .cloned()
            .expect("DatabaseWriter::execute declaration");
        let local_trait_method = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "local_ext_only" && unit.owner_identifier() == Some("LocalExt")
            })
            .cloned()
            .expect("LocalExt::local_ext_only declaration");
        let local_trait_unresolved_method = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "local_ext_unresolved_only"
                    && unit.owner_identifier() == Some("LocalExtUnresolved")
            })
            .cloned()
            .expect("LocalExtUnresolved::local_ext_unresolved_only declaration");
        let blanket_trait_method = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "blanket_ext_only"
                    && unit.owner_identifier() == Some("BlanketExt")
            })
            .cloned()
            .expect("BlanketExt::blanket_ext_only declaration");

        let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&rust);
        let limits = CallRelationLimits {
            receiver_budget: Default::default(),
            max_files: usize::MAX,
            max_source_bytes: usize::MAX,
            max_candidates: usize::MAX,
        };
        let result =
            CallRelationService::incoming_bounded(&rust, scope.token(), &execute, limits, None);
        let caller_names: std::collections::BTreeSet<String> = result
            .sites
            .iter()
            .map(|site| site.caller.fq_name().to_string())
            .collect();
        // Real callers MUST stay bound (including unannotated std Arc::new / Box::new wrappers).
        for expected in [
            "hel.real_direct_caller",
            "hel.real_arc_caller",
            "hel.real_box_caller",
            "hel.real_arc_new_caller",
            "hel.real_box_new_caller",
            "hel.real_std_result_caller",
        ] {
            assert!(
                caller_names.contains(expected),
                "real caller {expected} must remain bound: {caller_names:?}"
            );
        }
        // Truly undecided bare generic receiver still remains an unproven candidate.
        assert!(
            caller_names.contains("hel.bare_generic_caller"),
            "bare generic receiver must stay an unproven candidate: {caller_names:?}"
        );
        // External unindexed rusqlite receivers MUST NOT be matched by name onto DatabaseWriter::execute.
        for forbidden in [
            "hel.external_param_tx",
            "hel.external_param_conn",
            "hel.external_local_from_ctor",
            "hel.external_local_from_method",
            "hel.external_chained_return",
            "hel.external_chained_result_return",
            "hel.external_struct_field",
            "hel.qualified_external.external_qualified_ctor_without_use",
            "hel.qualified_external.external_try_tx_with_std_path",
        ] {
            assert!(
                !caller_names.contains(forbidden),
                "external unindexed receiver {forbidden} must not match DatabaseWriter::execute: {caller_names:?}"
            );
        }
        // Soundness: leaving external unindexed receivers unmatched MUST keep caller_inventory Incomplete,
        // never falsely claiming Complete.
        assert_eq!(
            result.caller_inventory,
            CallerInventoryCoverage::Incomplete,
            "excluded external unindexed receivers must keep caller_inventory Incomplete: {result:?}"
        );

        // Soundness cases (5992a): isolated trait-only methods implemented for an
        // external, unindexed type (`rusqlite::Connection`) each have a single
        // call site in the fixture so no other unresolved site can mask a silent
        // exclusion:
        // 1. Direct `conn: &Connection` resolves `impl LocalExt for Connection`
        //    and binds `call_local_trait_on_external`.
        // 2. Unresolved external constructor return `Connection::open_in_memory().unwrap()`
        //    stays open (`CallerInventoryCoverage::Incomplete`), never a silent
        //    `Complete` non-caller.
        // 3. Blanket `impl<T> BlanketExt for T` on `conn: &Connection` either binds
        //    or stays `CallerInventoryCoverage::Incomplete` (never a silent Complete
        //    non-caller).
        let local_trait_result = CallRelationService::incoming_bounded(
            &rust,
            scope.token(),
            &local_trait_method,
            limits,
            None,
        );
        let local_trait_callers: std::collections::BTreeSet<String> = local_trait_result
            .sites
            .iter()
            .map(|site| site.caller.fq_name().to_string())
            .collect();
        assert!(
            local_trait_callers.contains("hel.trait_ext.call_local_trait_on_external"),
            "LocalExt::local_ext_only implemented for rusqlite::Connection must stay bound on conn: &Connection: callers={local_trait_callers:?} result={local_trait_result:?}"
        );

        let local_trait_unresolved_result = CallRelationService::incoming_bounded(
            &rust,
            scope.token(),
            &local_trait_unresolved_method,
            limits,
            None,
        );
        let local_trait_unresolved_callers: std::collections::BTreeSet<String> =
            local_trait_unresolved_result
                .sites
                .iter()
                .map(|site| site.caller.fq_name().to_string())
                .collect();
        assert!(
            local_trait_unresolved_callers.is_empty(),
            "untyped external return should not name-match LocalExtUnresolved::local_ext_unresolved_only: {local_trait_unresolved_callers:?}"
        );
        assert_eq!(
            local_trait_unresolved_result.caller_inventory,
            CallerInventoryCoverage::Incomplete,
            "excluded external return site for LocalExtUnresolved::local_ext_unresolved_only must stay Incomplete, never a silent Complete non-caller: {local_trait_unresolved_result:?}"
        );

        let blanket_trait_result = CallRelationService::incoming_bounded(
            &rust,
            scope.token(),
            &blanket_trait_method,
            limits,
            None,
        );
        let blanket_trait_callers: std::collections::BTreeSet<String> = blanket_trait_result
            .sites
            .iter()
            .map(|site| site.caller.fq_name().to_string())
            .collect();
        assert!(
            blanket_trait_callers.contains("hel.trait_ext.call_blanket_trait_on_external")
                || blanket_trait_result.caller_inventory == CallerInventoryCoverage::Incomplete,
            "BlanketExt::blanket_ext_only on rusqlite::Connection must bind or stay Incomplete, never a silent Complete non-caller: callers={blanket_trait_callers:?} result={blanket_trait_result:?}"
        );

        // Warm-hit check: repeating the query within the same analyzer/scope
        // (and after other reverse queries evaluated the same call sites) must
        // preserve `external_unindexed_receiver` on completed-root memo hits.
        let warm_result =
            CallRelationService::incoming_bounded(&rust, scope.token(), &execute, limits, None);
        let warm_caller_names: std::collections::BTreeSet<String> = warm_result
            .sites
            .iter()
            .map(|site| site.caller.fq_name().to_string())
            .collect();
        assert_eq!(warm_caller_names, caller_names);
        assert_eq!(
            warm_result.caller_inventory,
            CallerInventoryCoverage::Incomplete
        );
    }

    /// A trait default body calls `self.retained_bytes()`, which selects the
    /// trait's declaration, never the concrete impl's. The concrete impl's
    /// reverse inventory must therefore stay open for unenumerable trait
    /// dispatch without reporting the default body's call as an incomplete
    /// resolution of the impl member.
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#16578: a trait default self call reported the concrete impl's reverse inventory as an incomplete call site"
    )]
    fn trait_default_self_call_keeps_the_impl_dispatch_open_without_an_incomplete_site() {
        let (fixture, rust) = inline_source_project(
            "trait_default_self_reverse",
            concat!(
                "pub trait RetainedBytes {\n",
                "    fn retained_bytes(&self) -> usize;\n",
                "    fn eviction_bytes(&self) -> usize { self.retained_bytes() }\n",
                "}\n",
                "pub struct BlobKey;\n",
                "impl RetainedBytes for BlobKey { fn retained_bytes(&self) -> usize { 4 } }\n",
                "pub fn direct(key: &BlobKey) -> usize { key.retained_bytes() }\n",
            ),
        );
        let declarations = rust.declarations(&fixture.file("src/lib.rs"));
        let target = declarations
            .iter()
            .find(|unit| {
                unit.identifier() == "retained_bytes" && unit.owner_identifier() == Some("BlobKey")
            })
            .unwrap_or_else(|| panic!("BlobKey::retained_bytes declaration: {declarations:?}"));
        let result = RustNativeCallRelations.incoming(&rust, target, rich_limits(), None);
        assert_eq!(
            result.caller_inventory,
            CallerInventoryCoverage::Incomplete,
            "trait dispatch stays open: {result:?}"
        );
        let incomplete = result
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.reason_kind.as_deref() == Some("native_call_resolution_incomplete")
            })
            .collect::<Vec<_>>();
        assert!(incomplete.is_empty(), "{incomplete:#?}");
        let callers = result
            .sites
            .iter()
            .map(|site| site.caller.identifier().to_owned())
            .collect::<Vec<_>>();
        assert_eq!(callers, ["direct"], "{result:?}");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#20077: Rust reverse callers and usages kept unrelated `recv.name()` method calls as unproven references to a function without a `self` receiver"
    )]
    fn method_call_syntax_cannot_name_a_function_without_a_receiver() {
        use brokk_bifrost_analysis::analyzer::QueryScope;

        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"hel\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                r#"macro_rules! keep { ($e:expr) => { $e }; }
pub mod api {
    pub fn prompt(x: u32) -> u32 { x }
    pub fn spoken(x: u32) -> u32 { x }
    pub fn direct_caller() { let _ = prompt(1); let _ = spoken(1); }
}
pub struct Client;
impl Client {
    pub fn prompt(&self, _x: u32) {}
    pub fn helper() -> u32 { 0 }
    pub fn unknown(#[cfg(any())] _x: u32) {}
}
pub fn generic_caller<T>(t: &T) { t.prompt(2); }
pub fn unsupported_caller() { (|| 0u32)().prompt(4); }
pub fn macro_caller<T>(t: &T) { keep!(t.spoken(6)); }
pub fn assoc_caller() { let _ = Client::helper(); let _ = Client::unknown(); }
pub fn assoc_method_syntax<T>(t: &T) { t.helper(); }
pub fn unknown_method_syntax<T>(t: &T) { t.unknown(); }
"#,
            )
            .build();
        let (_workspace, rust) =
            crate::analyzer::rust::test_support::certified_analyzer(project.root());
        let declarations = rust.declarations(&project.file("src/lib.rs"));
        let unit = |name: &str, owner: &str| {
            declarations
                .iter()
                .find(|unit| unit.identifier() == name && unit.owner_identifier() == Some(owner))
                .cloned()
                .unwrap_or_else(|| panic!("{owner}.{name} in {declarations:?}"))
        };
        let free = unit("prompt", "api");
        let macro_target = unit("spoken", "api");
        let method = unit("prompt", "Client");
        let associated = unit("helper", "Client");
        let unknown_arity = unit("unknown", "Client");
        let scope = brokk_bifrost_analysis::analyzer::AnalyzerQueryScope::new(&rust);
        let callers = |target: &CodeUnit| {
            let result = CallRelationService::incoming_bounded(
                &rust,
                scope.token(),
                target,
                rich_limits(),
                None,
            );
            let callers = result
                .sites
                .iter()
                .map(|site| {
                    (
                        site.caller.identifier().to_owned(),
                        site.proof == UsageProof::Proven,
                    )
                })
                .collect::<std::collections::BTreeSet<_>>();
            (callers, result)
        };
        let source = std::fs::read_to_string(project.root().join("src/lib.rs")).unwrap();
        let start_of = |text: &str| source.find(text).unwrap_or_else(|| panic!("{text}"));

        let (free_callers, free_result) = callers(&free);
        assert_eq!(
            free_callers,
            [("direct_caller".to_owned(), true)].into(),
            "{free_result:?}"
        );
        // The excluded method calls leave no per-site analysis failure.
        assert!(
            !free_result.diagnostics.iter().any(|diagnostic| matches!(
                diagnostic.facts.payload,
                CallRelationDiagnosticPayload::RustSelectedIncomplete { .. }
            )),
            "{free_result:?}"
        );
        let (associated_callers, associated_result) = callers(&associated);
        assert_eq!(
            associated_callers,
            [("assoc_caller".to_owned(), true)].into(),
            "{associated_result:?}"
        );
        // A receiver is possible, so an undecided method call stays a caller.
        let (method_callers, method_result) = callers(&method);
        assert!(
            method_callers.contains(&("generic_caller".to_owned(), false))
                && method_callers.contains(&("unsupported_caller".to_owned(), false)),
            "{method_result:?}"
        );
        // An unknown formal list proves no absent receiver.
        let (unknown_callers, unknown_result) = callers(&unknown_arity);
        assert!(
            unknown_callers.contains(&("unknown_method_syntax".to_owned(), false)),
            "{unknown_result:?}"
        );
        // A method call in a macro argument is not authored syntax: the
        // unknown expansion keeps the inventory open.
        let (_, macro_result) = callers(&macro_target);
        assert!(
            macro_result
                .sites
                .iter()
                .any(|site| site.caller.identifier() == "macro_caller")
                || macro_result.caller_inventory == CallerInventoryCoverage::Incomplete,
            "{macro_result:?}"
        );

        // Usages take the same exclusion.
        let selected =
            with_rust_selected_reverse_queries(&rust, &CancellationToken::default(), |queries| {
                Ok(queries
                    .inverse_for(&[free.clone(), associated.clone(), method.clone()])?
                    .expect("selected target rows"))
            });
        let RustSelectedReverseOutcome::Ready(rows) = selected else {
            panic!("selected reverse rows must be ready: {selected:?}");
        };
        let starts = |row: &EdgeDerivationResult| {
            row.edges
                .iter()
                .map(|edge| edge.site.range.start_byte)
                .collect::<std::collections::BTreeSet<_>>()
        };
        let method_sites = [
            start_of("prompt(2)"),
            start_of("prompt(4)"),
            start_of("t.helper()") + "t.".len(),
        ];
        for row in &rows[..2] {
            assert!(
                method_sites
                    .iter()
                    .all(|start| !starts(row).contains(start)),
                "{row:?}"
            );
        }
        assert!(
            starts(&rows[0]).contains(&start_of("prompt(1)")),
            "{:?}",
            rows[0]
        );
        assert!(
            starts(&rows[2]).contains(&start_of("prompt(2)"))
                && starts(&rows[2]).contains(&start_of("prompt(4)")),
            "{:?}",
            rows[2]
        );
    }
}
