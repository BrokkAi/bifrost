//! Pipeline adapter for guarded-path analysis.
//!
//! `analysis` precomputes one procedure, `events` classifies its effects,
//! `traverse` enumerates bounded acyclic paths and assembles rows, and `held`
//! tracks RAII values along a path. Interprocedural expansion composes
//! `ProcedureAnalysis` values through call frames; it does not change them.
//!
//! # What `complete` covers
//!
//! A row or query is complete when no open frontier affects it. Expansion
//! follows workspace callees only: an `External` dispatch boundary, which is
//! any standard-library or other dependency call, is treated as running no
//! user code and raising nothing. Standard-library code that calls back into
//! user code is therefore outside `complete`: a formatted value's `Display`
//! or `Debug` impl and a writer's `io::Write` or `fmt::Write` impl through
//! `format!`, `write!` and the print macros (and `format!` panicking when such
//! an impl returns an error), `Clone` through `vec![x; n]`, `Ord` through
//! sorting, `Hash` and `Eq` through hashed collections, and `Drop` run inside
//! std. The formatting macros are one case of this assumption, not an
//! exception. Standard macros the analysis does not model are omitted
//! expansions and open the paths that cross them.

use super::*;
use analysis::mapping_span;
use expand::Engine;
use interproc::Report;
use std::collections::BTreeMap;
use traverse::{RowDraft, Truncation};

macro_rules! budget_prose {
    ($($arg:tt)*) => {
        brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
            brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
            format_args!($($arg)*),
        )
    };
}

mod analysis;
mod calls;
mod consumers;
pub(super) mod contract_cases;
mod control;
mod events;
mod exit_run;
mod expand;
mod guard_identity;
mod held;
pub(super) mod identities;
mod interproc;
mod irrelevance;
mod payload;
mod state_effects;
mod summary;
#[cfg(test)]
mod tests;
mod traverse;
pub(super) mod value_transfers;
mod value_transfers_downstream;
mod value_transfers_downstream_interproc;
mod value_transfers_interproc;

#[cfg(test)]
thread_local! {
    static LAST_STATES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_REACH_VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LAST_BFS_CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Debug)]
pub(super) struct GuardedPathValue {
    pub(super) row: CodeQueryGuardedPath,
    // A procedure file identifies the evidence owner when no event location exists.
    pub(super) procedure_file: ProjectFile,
    pub(super) event_location: Option<(ProjectFile, Option<std::ops::Range<usize>>)>,
}

impl GuardedPathValue {
    pub(super) fn event_file(&self) -> Option<&ProjectFile> {
        let path = self.row.event.file.as_deref()?;
        let (file, _) = self
            .event_location
            .as_ref()
            .expect("guarded-path event with a file carries its ProjectFile");
        debug_assert_eq!(path, rel_path_string(file));
        Some(file)
    }

    pub(super) fn source_file(&self) -> &ProjectFile {
        self.event_file().unwrap_or(&self.procedure_file)
    }

    fn byte_span(&self) -> Option<std::ops::Range<usize>> {
        self.event_location
            .as_ref()
            .and_then(|(_, span)| span.clone())
    }

    fn key(&self) -> DetailedCodeQueryKey {
        DetailedCodeQueryKey::GuardedPath {
            path_id: self.row.path_id.clone(),
        }
    }

    pub(super) fn result_ref(&self) -> CodeQueryResultRef {
        CodeQueryResultRef::GuardedPath {
            path_id: self.row.path_id.clone(),
            path: self.row.event.file.clone(),
            range: self.row.event.range,
            event_kind: self.row.event.kind,
        }
    }

    pub(super) fn detailed_evidence(
        &self,
        result_index: usize,
        source: Option<&str>,
    ) -> DetailedCodeQueryEvidence {
        let byte_span = self.byte_span();
        DetailedCodeQueryEvidence {
            selected_pattern_source: Default::default(),
            result_index,
            domain: DetailedCodeQueryDomain::GuardedPath,
            key: self.key(),
            file: self.source_file().clone(),
            source_slice_sha256: source
                .zip(byte_span.as_ref())
                .and_then(|(source, span)| source_slice_sha256(source, span)),
            byte_span,
            identities: DetailedCodeQueryProvenanceIdentities::None,
            stable_owner_candidate: None,
            provenance: Vec::new(),
            source_occurrence: None,
            decorated_parameter: None,
            call_path_evidence: None,
            runtime_keyed_read: None,
        }
    }

    pub(super) fn detailed_provenance(
        &self,
        analyzer: &dyn IAnalyzer,
        cache: &PipelineRenderCache,
    ) -> DetailedCodeQueryProvenanceRefEvidence {
        let byte_span = self.byte_span();
        DetailedCodeQueryProvenanceRefEvidence {
            domain: DetailedCodeQueryDomain::GuardedPath,
            key: self.key(),
            file: self.source_file().clone(),
            source_slice_sha256: byte_span.as_ref().and_then(|span| {
                cached_source_slice_sha256(analyzer, cache, self.source_file(), span)
            }),
            byte_span,
            display_range: self.row.event.range,
            identities: DetailedCodeQueryProvenanceIdentities::None,
        }
    }
}

/// One procedure to analyze, and the call sites that pin its event endpoint
/// when the seed was a call.
struct Target {
    procedure: SemanticProcedureValue,
    call_sites: Option<Vec<crate::analyzer::semantic::CallSiteId>>,
}

fn partial_diagnostic(
    language: &'static str,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
) -> CodeQueryDiagnostic {
    incomplete_diagnostic(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        Incompleteness::Content,
        language,
        message,
        Vec::new(),
    )
}

fn bounded_diagnostic(
    language: &'static str,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
    impact: CodeQueryDiagnosticImpact,
) -> CodeQueryDiagnostic {
    brokk_bifrost_rql_api::structural::results::diagnostic_with_impact(
        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
        Incompleteness::Content,
        language,
        message,
        Vec::new(),
        impact,
    )
}

/// Positions of the diagnostics `push_once` merges into, for one pipeline step
/// execution across all its seeds. Executor attribution and branch retry edit
/// the diagnostics only after the step returns, so the positions stay valid.
#[derive(Default)]
pub(super) struct DiagnosticSink {
    diagnostics: super::first_seen_index::FirstSeenIndex,
    lists: HashMap<usize, DiagnosticLists>,
    indexed_len: usize,
}

#[derive(Default)]
struct DiagnosticLists {
    roots: super::first_seen_index::FirstSeenIndex,
    related: super::first_seen_index::FirstSeenIndex,
    sites: super::first_seen_index::FirstSeenIndex,
}

// The remaining key fields are verified by same_diagnostic; hashing this
// borrowed subset avoids allocating key copies.
fn diagnostic_hash(d: &CodeQueryDiagnostic) -> u64 {
    super::first_seen_index::identity_hash(&(
        d.step_index,
        &d.branch,
        d.language,
        &d.message,
        &d.source,
        &d.withheld_rows_path,
    ))
}

fn same_diagnostic(a: &CodeQueryDiagnostic, b: &CodeQueryDiagnostic) -> bool {
    a.step_index == b.step_index
        && a.branch == b.branch
        && a.impact == b.impact
        && a.code == b.code
        && a.incompleteness == b.incompleteness
        && a.language == b.language
        && a.message == b.message
        && a.source == b.source
        && a.withheld_rows_path == b.withheld_rows_path
}

fn root_hash(root: &CodeQueryExhaustedRoot) -> u64 {
    super::first_seen_index::identity_hash(&(&root.path, &root.procedure, &root.lane, &root.stage))
}

fn same_root(a: &CodeQueryExhaustedRoot, b: &CodeQueryExhaustedRoot) -> bool {
    a.path == b.path && a.procedure == b.procedure && a.lane == b.lane && a.stage == b.stage
}

/// Merge diagnostics with the same step, branch, impact, code, incompleteness,
/// language, message, source and withheld path. Keep first-seen root witnesses,
/// related sources and ambiguity sites, and union origin paths.
pub(super) fn push_once(
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    diagnostic: CodeQueryDiagnostic,
) {
    // A shrink invalidates per-diagnostic positions as well as the outer index.
    if diagnostics.len() < sink.indexed_len {
        sink.lists.clear();
    }
    sink.indexed_len = diagnostics.len();
    if let Some(position) =
        sink.diagnostics
            .find(diagnostics, &diagnostic, diagnostic_hash, same_diagnostic)
    {
        let existing = &mut diagnostics[position];
        let lists = sink.lists.entry(position).or_default();
        existing.origin_paths.merge(&diagnostic.origin_paths);
        for root in diagnostic.exhausted_roots {
            if lists
                .roots
                .find(&existing.exhausted_roots, &root, root_hash, same_root)
                .is_none()
            {
                existing.exhausted_roots.push(root);
            }
        }
        for related in diagnostic.related {
            if lists
                .related
                .find(
                    &existing.related,
                    &related,
                    super::first_seen_index::identity_hash,
                    PartialEq::eq,
                )
                .is_none()
            {
                existing.related.push(related);
            }
        }
        for site in diagnostic.ambiguity_sites {
            if lists
                .sites
                .find(
                    &existing.ambiguity_sites,
                    &site,
                    super::first_seen_index::identity_hash,
                    PartialEq::eq,
                )
                .is_none()
            {
                existing.ambiguity_sites.push(site);
            }
        }
    } else {
        diagnostics.push(diagnostic);
    }
}

fn budget_diagnostic(
    language: &'static str,
    code: CodeQueryDiagnosticCode,
    message: brokk_bifrost_core::bounded_output::BoundedProse,
    root: CodeQueryExhaustedRoot,
) -> CodeQueryDiagnostic {
    incomplete_diagnostic(
        code,
        Incompleteness::Operational(DerivationExecutionCause::Budget),
        language,
        message,
        vec![root],
    )
}

fn exhausted_root(
    path: String,
    procedure: String,
    lane: &str,
    consumed: usize,
    limit: usize,
) -> CodeQueryExhaustedRoot {
    CodeQueryExhaustedRoot {
        path,
        procedure: Some(procedure),
        lane: lane.to_owned(),
        stage: Some("guarded_paths".to_owned()),
        budget: Some(CodeQueryExhaustedBudget { consumed, limit }),
        charge: None,
        feedback_iteration: None,
    }
}

trait BudgetTailRow {
    /// The opens the shared tail reports as content diagnostics. A row whose
    /// open has its own typed diagnostic leaves that open out; an operational
    /// budget frontier is never one.
    fn opens(&self) -> impl Iterator<Item = &GuardedPathOpenFrontier>;
    fn complete(&self) -> bool;
}

impl BudgetTailRow for RowDraft {
    fn opens(&self) -> impl Iterator<Item = &GuardedPathOpenFrontier> {
        self.row.open.iter()
    }
    fn complete(&self) -> bool {
        self.row.complete
    }
}

/// Report path opens and apply the shared pipeline budget after deterministic sorting.
#[allow(clippy::too_many_arguments)]
fn finish_budget_tail<T: BudgetTailRow>(
    rows: &mut Vec<T>,
    mut classification: BTreeMap<String, BTreeSet<String>>,
    truncated: Truncation,
    language: &'static str,
    operator: &str,
    path: String,
    procedure_id: String,
    budget: &CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
) {
    for row in rows.iter() {
        let mut opens = row.opens().peekable();
        if row.complete() && opens.peek().is_none() {
            continue;
        }
        for open in opens {
            // A budget stop is operational (#12410): its own diagnostic reports
            // it, and the frontier stays on the row, so it is never also a
            // content gap.
            if open.kind == GuardedPathOpenKind::BudgetExceeded {
                continue;
            }
            classification
                .entry(format!("{:?}", open.kind))
                .or_default()
                .insert(open.detail.clone());
        }
    }
    for (kind, details) in classification {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                    format_args!("{operator}: {kind}: {details:?}"),
                    format_args!("{operator}: {kind}"),
                    details.iter(),
                ),
            ),
        );
    }
    match truncated {
        Truncation::None | Truncation::BudgetRefused => {}
        Truncation::Cancelled => super::pipeline::push_cancelled_diagnostic(diagnostics),
    }
    let remaining = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows);
    if rows.len() > remaining {
        push_once(
            diagnostics,
            sink,
            budget_diagnostic(
                language,
                CodeQueryDiagnosticCode::PipelineBudgetExhausted,
                brokk_bifrost_core::bounded_prose!(
                    "{operator} produced {} rows but the pipeline admits {remaining} more",
                    rows.len()
                ),
                exhausted_root(
                    path,
                    procedure_id,
                    "query/pipeline_rows",
                    budget.pipeline_rows,
                    limits.max_pipeline_rows,
                ),
            ),
        );
        rows.truncate(remaining);
    }
}

/// The enclosing procedure and exact call sites of a call seed.
fn call_target(
    semantic: &mut SemanticQueryContext<'_>,
    file: &ProjectFile,
    range: Range,
    language: &'static str,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
) -> Option<Target> {
    let identity = semantic
        .materialized_outcome(file)
        .ok()
        .and_then(|outcome| {
            outcome
                .available_value()
                .map(|artifact| artifact.key().revision().content())
        });
    let Some(identity) = identity else {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_prose!(
                    "guarded-paths could not materialize the semantic artifact of {}",
                    rel_path_string(file)
                ),
            ),
        );
        return None;
    };
    for procedure in semantic.procedure_of_source_range(file, range, identity) {
        let sem = procedure.handle.semantics();
        let sites: Vec<_> = sem
            .call_sites()
            .iter()
            .filter(|call| mapping_span(sem, call.source) == (range.start_byte..range.end_byte))
            .map(|call| call.id)
            .collect();
        if !sites.is_empty() {
            return Some(Target {
                procedure,
                call_sites: Some(sites),
            });
        }
    }
    push_once(
        diagnostics,
        sink,
        partial_diagnostic(
            language,
            brokk_bifrost_core::bounded_prose!(
                "guarded-paths found no enclosing procedure with an exact call site at bytes {}..{} of {}",
                range.start_byte,
                range.end_byte,
                rel_path_string(file)
            ),
        ),
    );
    None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_guarded_paths<'a>(
    analyzer: &'a dyn IAnalyzer,
    token: QueryToken<'_>,
    _workspace: Option<&'a WorkspaceAnalyzer>,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    _flow_state_cache: &mut FlowStateTraversalCache<'a>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    seed: &PipelineValue,
    direction: GuardedPathDirection,
    event: GuardedPathEventFilter,
    depth: u8,
) -> Vec<PipelineValue> {
    let language = crate::analyzer::common::language_for_file(code_row_file(seed)).config_label();
    let invalid_seed = match seed {
        PipelineValue::StructuralMatch(seed) => {
            let node = seed.facts.node(seed.fact_match.node);
            if !node
                .kind
                .satisfies(crate::analyzer::structural::NormalizedKind::Call)
            {
                Some("guarded-paths requires a call expression as its structural seed")
            } else if direction != GuardedPathDirection::Outgoing
                || !matches!(
                    event,
                    GuardedPathEventFilter::Call | GuardedPathEventFilter::All
                )
            {
                Some("guarded-paths call seeds require outgoing direction and call or all events")
            } else {
                None
            }
        }
        PipelineValue::CallSite(_) => {
            if direction != GuardedPathDirection::Outgoing
                || !matches!(
                    event,
                    GuardedPathEventFilter::Call | GuardedPathEventFilter::All
                )
            {
                Some("guarded-paths call seeds require outgoing direction and call or all events")
            } else {
                None
            }
        }
        PipelineValue::Semantic(SemanticPipelineValue::Procedure(_)) => None,
        _ => Some("guarded-paths requires a procedure or call expression seed"),
    };
    if let Some(message) = invalid_seed {
        let mut diagnostic = incomplete_diagnostic(
            CodeQueryDiagnosticCode::InvalidPlan,
            Incompleteness::Content,
            language,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(message),
            Vec::new(),
        );
        diagnostic.impact = CodeQueryDiagnosticImpact::Invalid;
        diagnostics.push(diagnostic);
        return Vec::new();
    }
    // A zero-depth incoming query has no caller frames to enumerate.
    if direction == GuardedPathDirection::Incoming && depth == 0 {
        return Vec::new();
    }
    let uncancelled = CancellationToken::new();
    let cancel = cancellation.unwrap_or(&uncancelled);
    if cancel.is_cancelled() {
        super::pipeline::push_cancelled_diagnostic(diagnostics);
        return Vec::new();
    }
    let Some(semantic) = semantic else {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "guarded-paths requires a semantic workspace and none is available",
                ),
            ),
        );
        return Vec::new();
    };
    let target = match seed {
        PipelineValue::Semantic(SemanticPipelineValue::Procedure(procedure)) => Some(Target {
            procedure: (**procedure).clone(),
            call_sites: None,
        }),
        PipelineValue::CallSite(site) => call_target(
            semantic,
            &site.0.file,
            site.0.range,
            language,
            diagnostics,
            sink,
        ),
        PipelineValue::StructuralMatch(seed) => call_target(
            semantic,
            &seed.file,
            super::relations::seed_range(seed),
            language,
            diagnostics,
            sink,
        ),
        _ => unreachable!("invalid seeds returned above"),
    };
    let Some(target) = target else {
        return Vec::new();
    };
    let procedure = &target.procedure;
    let path = rel_path_string(procedure.file());
    let mut report = Report::new(language, diagnostics, sink);
    let provider = semantic.icfg_provider();
    let (arena, resolutions, mut chains) = match direction {
        GuardedPathDirection::Outgoing => {
            let plan = interproc::plan_outgoing(
                semantic,
                &provider,
                &mut report,
                cancel,
                procedure,
                target.call_sites.as_deref(),
                depth,
                &path,
            );
            (plan.arena, plan.resolutions, Vec::new())
        }
        GuardedPathDirection::Incoming => {
            let plan = interproc::plan_incoming(
                analyzer,
                token,
                semantic,
                budget,
                limits,
                cancel,
                &mut report,
                procedure,
                depth,
                &path,
            );
            (plan.arena, HashMap::default(), plan.chains)
        }
    };
    if cancel.is_cancelled() {
        report.cancel();
        return Vec::new();
    }

    let wanted = |kind: GuardedPathEventKind| match event {
        GuardedPathEventFilter::All => true,
        GuardedPathEventFilter::Call => kind == GuardedPathEventKind::Call,
        GuardedPathEventFilter::Write => kind == GuardedPathEventKind::Write,
        GuardedPathEventFilter::Return => kind == GuardedPathEventKind::Return,
        GuardedPathEventFilter::Raise => kind == GuardedPathEventKind::Raise,
    };
    let mut caller_sites: HashMap<usize, BTreeSet<crate::analyzer::semantic::CallSiteId>> =
        HashMap::default();
    for chain in &chains {
        for edge in &chain.edges {
            caller_sites
                .entry(edge.caller)
                .or_default()
                .insert(edge.site);
        }
    }
    // Every visited procedure is analyzed once, one file window at a time,
    // and reduced to a handle-free summary.
    let needs = summary::Needs {
        wanted: &wanted,
        direction,
        depth,
        pinned: target.call_sites.as_deref(),
        caller_sites: &caller_sites,
        exit_payloads: false,
        callee_substitution: false,
        port: None,
    };
    let account = super::semantic::GuardedPathsResidentAccount::new(semantic);
    let Some(summarized) = summary::summarize(
        analyzer,
        token,
        &account,
        &provider,
        cancel,
        &mut report,
        &arena,
        procedure,
        &needs,
    ) else {
        return Vec::new();
    };

    if direction == GuardedPathDirection::Incoming {
        let control_changed = summarized.summaries[0]
            .as_ref()
            .is_none_or(|summary| summary.control_changed);
        interproc::project_incoming_returns(
            &mut account.semantic.borrow_mut(),
            &provider,
            procedure,
            &arena,
            &mut chains,
            control_changed,
        );
    }

    let remaining = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows);
    // One row past the pipeline's room is enough to report that rows were cut.
    let row_cap = remaining.saturating_add(1);
    let mut engine = Engine::new(
        &account,
        summarized.summaries,
        summarized.states,
        summarized.truncation,
    );
    // Gaps in event classification are query-level facts, reported whether or
    // not any event survives the event filter or a downstream filter.
    let mut classification: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (kind, detail) in engine.classification() {
        classification
            .entry(format!("{kind:?}"))
            .or_default()
            .insert(detail.clone());
    }
    let mut drafts = match direction {
        GuardedPathDirection::Outgoing => expand::outgoing_rows(
            &mut engine,
            &arena,
            &resolutions,
            &mut report,
            cancel,
            &wanted,
            target.call_sites.as_deref(),
            depth,
            row_cap,
        ),
        GuardedPathDirection::Incoming => {
            expand::incoming_rows(&mut engine, cancel, &chains, &wanted, row_cap)
        }
    };
    let truncated = engine.truncation;
    let draft_exhausted = engine.draft_budget_exhausted.get();
    if draft_exhausted {
        report.budget(
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            budget_prose!("guarded-paths resident memory refused composed rows or caller frames; affected events retain anchors when possible"),
            exhausted_root(
                path.clone(),
                procedure.wire_id(),
                "guarded_paths/retained_bytes",
                0,
                0,
            ),
        );
    }
    for message in engine.skipped.borrow().iter() {
        report.budget(
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            budget_prose!("{message}"),
            exhausted_root(
                path.clone(),
                procedure.wire_id(),
                "guarded_paths/retained_bytes",
                0,
                0,
            ),
        );
    }
    #[cfg(test)]
    LAST_STATES.with(|last| last.set(engine.states));
    drafts.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    let diagnostics = report.diagnostics;
    let sink = report.sink;

    finish_budget_tail(
        &mut drafts,
        classification,
        truncated,
        language,
        "guarded-paths",
        path,
        procedure.wire_id(),
        budget,
        limits,
        diagnostics,
        sink,
    );

    if drafts
        .iter()
        .any(|draft| draft.row.feasibility == GuardedPathFeasibility::RepresentedCfgPath)
    {
        let diagnostic = bounded_diagnostic(
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "guarded-paths does not SMT-decide guard conjunctions; rows with feasibility: represented_cfg_path certify represented control-flow paths only",
            ),
            CodeQueryDiagnosticImpact::Advisory,
        );
        push_once(diagnostics, sink, diagnostic);
    }

    drafts
        .into_iter()
        .map(|draft| {
            PipelineValue::GuardedPath(Box::new(GuardedPathValue {
                row: draft.row,
                procedure_file: procedure.file().clone(),
                event_location: draft.event_location,
            }))
        })
        .collect()
}
