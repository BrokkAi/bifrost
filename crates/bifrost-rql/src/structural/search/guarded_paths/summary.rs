//! Handle-free per-procedure summaries.
//!
//! Each visited procedure is re-acquired through the shared artifact cache,
//! analyzed once, reduced to the compact facts the row walks need, and dropped
//! before the next file window opens. A summary holds ranges, strings and
//! dense ids: no `SemanticProcedureValue`, no procedure handle and no artifact
//! allocation outlives the window that produced it.

use super::analysis::{AnalysisStop, analyze_procedure};
use super::guard_identity::{self, GuardIdentity};
use super::interproc::{Arena, Report};
use super::traverse::{PathParts, RowBuilder, Truncation};
use super::*;
use crate::analyzer::semantic::{CallSiteId, ControlContinuation, ReturnTransferKind};
use std::ops::Range as ByteRange;

/// Fixed retained cost of one summarized event, before its path parts.
const EVENT_DETAIL_BYTES: usize = 2048;

/// What a row needs from one selected event.
pub(super) struct EventDetail {
    pub(super) record: GuardedPathEvent,
    pub(super) site: Option<GuardedPathSiteRef>,
    pub(super) continuation: GuardedPathContinuation,
    pub(super) continuation_open: Option<String>,
    pub(super) exit_after: Option<ReturnTransferKind>,
    pub(super) location: Option<(ProjectFile, ByteRange<usize>)>,
    pub(super) parts: Vec<std::rc::Rc<PathParts>>,
    pub(super) anchor: std::rc::Rc<PathParts>,
    /// Where the caller resumes after this call returns normally and where an
    /// exception leaving it lands.
    pub(super) resumes: Option<(
        Option<GuardedPathContinuation>,
        Option<GuardedPathContinuation>,
    )>,
}

pub(super) struct EventFacts {
    pub(super) kind: GuardedPathEventKind,
    pub(super) call_site: Option<CallSiteId>,
    pub(super) async_mode: Option<GuardedPathAsyncMode>,
    pub(super) point: u32,
    pub(super) index: u32,
    /// Present for the events the walk selected or expands.
    pub(super) detail: Option<EventDetail>,
}

#[cfg(test)]
thread_local! {
    /// Refuse the retention of a summary's formals and gaps.
    pub(super) static REFUSE_RETENTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Make the seed procedure's exact selection partial, as a partially
    /// materialized procedure is.
    pub(super) static FORCE_SELECTION_GAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The same for the one procedure of this name.
    pub(super) static FORCE_SELECTION_GAP_OF: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) struct ProcedureSummary {
    pub(super) control_changed: bool,
    pub(super) reference: GuardedPathProcedureRef,
    pub(super) events: Vec<EventFacts>,
    /// Classification gaps of every event, selected or not.
    pub(super) classification: Vec<(GuardedPathOpenKind, String)>,
    /// The receiver and formals, kept only for value transfers.
    pub(super) inputs: Vec<super::payload::InputPort>,
    /// What makes every value-transfer row of the procedure incomplete, in
    /// one set the row finalizer applies: the selection gap, the live gaps that
    /// hide something, the gap-cap overflows and a dropped gap table.
    pub(super) procedure_open: Vec<ProcedureOpen>,
}

/// One frontier of the procedure-level incompleteness set.
pub(super) struct ProcedureOpen {
    pub(super) kind: GuardedPathOpenKind,
    pub(super) detail: String,
    pub(super) range: Option<CodeQueryRange>,
}

/// Which events of which procedure the walk needs.
pub(super) struct Needs<'n> {
    pub(super) wanted: &'n dyn Fn(GuardedPathEventKind) -> bool,
    pub(super) direction: GuardedPathDirection,
    pub(super) depth: u8,
    /// The exact call sites a call seed pins in the root procedure.
    pub(super) pinned: Option<&'n [CallSiteId]>,
    /// The call sites of each caller procedure that pivot into the next frame.
    pub(super) caller_sites: &'n HashMap<usize, BTreeSet<CallSiteId>>,
    /// Preserve all producer points needed to distinguish exit payloads.
    pub(super) exit_payloads: bool,
    /// Contract cases at a requested depth above zero: each loop's calls are
    /// tabulated once, because a call in a loop the route enters is on the
    /// route and its callee is not substituted.
    pub(super) callee_substitution: bool,
    /// The value-transfer port the query selects, for value transfers only:
    /// it keeps the ordered transfers behind each operand's origin and shapes
    /// what the port reads (the `write` port's events, the `input` port's
    /// formals, the gaps that can hide a `write` or `argument` port).
    pub(super) port: Option<ValueTransferPort>,
}

impl Needs<'_> {
    fn event(
        &self,
        procedure: usize,
        kind: GuardedPathEventKind,
        call: Option<CallSiteId>,
    ) -> bool {
        let is_call = kind == GuardedPathEventKind::Call && call.is_some();
        match self.direction {
            GuardedPathDirection::Outgoing => {
                // The root is never re-entered (it is always on the call
                // stack), so a pinned seed needs only its pinned call sites.
                let pinned_here = procedure != 0
                    || self
                        .pinned
                        .is_none_or(|pinned| call.is_some_and(|site| pinned.contains(&site)));
                pinned_here && ((self.wanted)(kind) || (self.depth >= 1 && is_call))
            }
            GuardedPathDirection::Incoming => {
                (procedure == 0 && (self.wanted)(kind))
                    || call.is_some_and(|site| {
                        is_call
                            && self
                                .caller_sites
                                .get(&procedure)
                                .is_some_and(|sites| sites.contains(&site))
                    })
            }
        }
    }

    fn resumes(&self, procedure: usize, call: Option<CallSiteId>) -> bool {
        self.direction == GuardedPathDirection::Incoming
            && call.is_some_and(|site| {
                self.caller_sites
                    .get(&procedure)
                    .is_some_and(|sites| sites.contains(&site))
            })
    }
}

pub(super) struct Summaries {
    pub(super) summaries: Vec<Option<ProcedureSummary>>,
    pub(super) states: usize,
    pub(super) truncation: Truncation,
}

/// The retained bytes of one open frontier whose detail and file path have the
/// given lengths: the one measure the estimate and every reserve share.
pub(super) fn frontier_bytes(detail_len: usize, file_len: Option<usize>) -> usize {
    96 + detail_len + file_len.map_or(0, |len| len + 24)
}

fn text(value: &Option<String>) -> usize {
    value.as_ref().map_or(0, |value| value.len() + 24)
}

fn site(site: &GuardedPathSiteRef) -> usize {
    128 + site.file.len() + text(&site.call_site_id) + text(&site.ast_id) + text(&site.snippet)
}

/// A conservative byte estimate of the witnesses of one row or one path,
/// including the strings and vectors nested inside each.
#[allow(clippy::too_many_arguments)]
pub(super) fn estimate_witnesses(
    collapsed_branches: &[GuardedPathCollapsedBranch],
    guards: &[GuardedPathGuard],
    prior: &[GuardedPathPriorEvent],
    may_prior: &[GuardedPathMayPriorEvent],
    alternatives: &[GuardedPathAlternatives],
    held: &[GuardedPathHeldValue],
    loops: &[GuardedPathLoopSummary],
    open: &[GuardedPathOpenFrontier],
) -> usize {
    const RANGE: usize = 48;
    let guards: usize = guards
        .iter()
        .map(|guard| {
            192 + text(&guard.file)
                + text(&guard.normalized)
                + text(&guard.pattern_text)
                + text(&guard.avoids_early_exit)
                + RANGE
                    * (guard.prior_arms_unselected.len() + guard.prior_arm_guards_possible.len())
                + guard
                    .reaching_defs
                    .iter()
                    .map(|definition| {
                        128 + text(&definition.file)
                            + text(&definition.value_version)
                            + definition.origin_kind.len()
                            + text(&definition.snippet)
                    })
                    .sum::<usize>()
        })
        .sum();
    let prior: usize = prior
        .iter()
        .map(|prior| 128 + text(&prior.file) + text(&prior.target_or_place))
        .sum();
    let may_prior: usize = may_prior
        .iter()
        .map(|prior| 128 + text(&prior.file) + text(&prior.target_or_place))
        .sum();
    let held: usize = held
        .iter()
        .map(|held| {
            192 + text(&held.binding_name)
                + held.place_id.len()
                + text(&held.receiver_or_place)
                + text(&held.detail)
                + site(&held.acquired_at)
        })
        .sum();
    let loops: usize = loops
        .iter()
        .map(|summary| 64 + RANGE * summary.header_ranges.len())
        .sum();
    let open: usize = open
        .iter()
        .map(|frontier| {
            frontier_bytes(
                frontier.detail.len(),
                frontier.file.as_deref().map(str::len),
            )
        })
        .sum();
    256 + collapsed_branches
        .iter()
        .map(|branch| RANGE + 24 + text(&branch.file))
        .sum::<usize>()
        + guards
        + prior
        + may_prior
        + estimate_alternatives(alternatives)
        + held
        + loops
        + open
}

/// The retained bytes of nested decisions, counted with an explicit stack.
fn estimate_alternatives(alternatives: &[GuardedPathAlternatives]) -> usize {
    const RANGE: usize = 48;
    let mut total = 0usize;
    let mut pending: Vec<&GuardedPathAlternatives> = alternatives.iter().collect();
    while let Some(entry) = pending.pop() {
        total += 160 + text(&entry.file) + 2 * RANGE;
        for arm in &entry.arms {
            total += 128
                + estimate_witnesses(
                    &arm.collapsed_branches,
                    &arm.guards,
                    &[],
                    &arm.events,
                    &[],
                    &arm.held,
                    &[],
                    &[],
                );
            pending.extend(arm.alternatives.iter());
        }
    }
    total
}

/// The retained bytes of one arm of a region, nested decisions included.
pub(super) fn estimate_arm_bytes(arm: &GuardedPathArm) -> usize {
    estimate_witnesses(
        &arm.collapsed_branches,
        &arm.guards,
        &[],
        &arm.events,
        &arm.alternatives,
        &arm.held,
        &[],
        &[],
    )
}

pub(super) fn estimate_bytes(parts: &PathParts) -> usize {
    // Folded decisions are shared with the procedure's memo, which charged
    // their arms when it built them; a family pays only for its reference.
    estimate_witnesses(
        &parts.collapsed_branches,
        &parts.guards,
        &parts.prior,
        &parts.may_prior,
        &[],
        &parts.held,
        &parts.loops,
        &parts.open,
    ) + 96 * parts.alternatives.len()
        + parts
            .omitted
            .iter()
            .map(|(file, item)| 48 + file.as_ref().map_or(0, String::len) + item.len())
            .sum::<usize>()
        + parts
            .omitted_open
            .as_ref()
            .map_or(0, |(file, _)| 48 + file.as_ref().map_or(0, String::len))
        + parts
            .guarded_match
            .iter()
            .map(|(file, _)| {
                std::mem::size_of::<super::traverse::LocatedGuardedMatch>()
                    + file.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
        + 4 * parts.identity_key().len()
        + parts
            .payload
            .as_ref()
            .map_or(0, super::payload::ExitPayload::retained_bytes)
        + parts
            .effects
            .as_ref()
            .map_or(0, super::state_effects::RouteEffects::retained_bytes)
}

/// The retained bytes of one queued call frame.
pub(super) fn estimate_frame_bytes(frame: &super::expand::FrameRef) -> usize {
    let call = &frame.call;
    192 + site(&call.call_site)
        + call.callee.file.len()
        + call.callee.name.len()
        + text(&call.callee.procedure_id)
        + call
            .bindings
            .iter()
            .map(|binding| 96 + binding.formal.len() + text(&binding.actual) + binding.kind.len())
            .sum::<usize>()
        + frame
            .dispatch_opens
            .iter()
            .map(|(_, detail)| 48 + detail.len())
            .sum::<usize>()
}

/// Event metadata can dominate its fixed header for high-arity calls.
fn estimate_event_detail_bytes(detail: &EventDetail) -> usize {
    let record = &detail.record;
    let continuation =
        |value: &GuardedPathContinuation| 128 + text(&value.file) + text(&value.detail);
    EVENT_DETAIL_BYTES
        + text(&record.file)
        + text(&record.point_id)
        + text(&record.target_or_place)
        + text(&record.cfg_gate)
        + text(&record.exit_or_panic_origin)
        + record.operands.capacity() * std::mem::size_of::<String>()
        + record.operands.iter().map(String::capacity).sum::<usize>()
        + record.containing_invocation.as_ref().map_or(0, site)
        + detail.site.as_ref().map_or(0, site)
        + continuation(&detail.continuation)
        + text(&detail.continuation_open)
        + detail
            .location
            .as_ref()
            .map_or(0, |(file, _)| 64 + rel_path_string(file).len())
        + detail.resumes.as_ref().map_or(0, |(normal, exceptional)| {
            normal.as_ref().map_or(0, continuation) + exceptional.as_ref().map_or(0, continuation)
        })
}

/// The retained bytes of one composed row.
pub(super) fn estimate_row_bytes(row: &CodeQueryGuardedPath) -> usize {
    let calls: usize = row
        .calls
        .iter()
        .map(|call| {
            192 + site(&call.call_site)
                + call.callee.file.len()
                + call.callee.name.len()
                + text(&call.callee.procedure_id)
                + call
                    .bindings
                    .iter()
                    .map(|binding| {
                        96 + binding.formal.len() + text(&binding.actual) + binding.kind.len()
                    })
                    .sum::<usize>()
        })
        .sum();
    let event = 256
        + text(&row.event.file)
        + text(&row.event.target_or_place)
        + row
            .event
            .operands
            .iter()
            .map(|operand| operand.len() + 24)
            .sum::<usize>();
    estimate_witnesses(
        &row.collapsed_branches,
        &row.guards,
        &row.prior,
        &row.may_prior,
        &row.alternatives,
        &row.held,
        &row.loops,
        &row.open,
    ) + calls
        + event
        + text(&row.continuation.detail)
        + 512
}

/// Summarize every visited procedure, one file window at a time. `None` means
/// the seed itself has no usable analysis; the reason is already reported.
#[allow(clippy::too_many_arguments)]
pub(super) fn summarize(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    provider: &crate::analyzer::semantic::WorkspaceIcfgProvider<'_>,
    cancel: &CancellationToken,
    report: &mut Report<'_>,
    arena: &Arena,
    seed: &SemanticProcedureValue,
    needs: &Needs<'_>,
) -> Option<Summaries> {
    summarize_inner(
        analyzer, token, account, provider, cancel, report, arena, seed, needs, None,
    )
}

/// A seed-local projection performed before the builder's first route walk.
pub(super) type LiveProjection<'a> = dyn FnMut(
        &mut RowBuilder<'_, '_>,
        &mut SemanticQueryContext<'_>,
        &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    ) -> Truncation
    + 'a;

#[allow(clippy::too_many_arguments)]
pub(super) fn summarize_live(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    provider: &crate::analyzer::semantic::WorkspaceIcfgProvider<'_>,
    cancel: &CancellationToken,
    report: &mut Report<'_>,
    arena: &Arena,
    seed: &SemanticProcedureValue,
    needs: &Needs<'_>,
    project: &mut LiveProjection<'_>,
) -> Option<Summaries> {
    summarize_inner(
        analyzer,
        token,
        account,
        provider,
        cancel,
        report,
        arena,
        seed,
        needs,
        Some(project),
    )
}

#[allow(clippy::too_many_arguments)]
fn summarize_inner(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    provider: &crate::analyzer::semantic::WorkspaceIcfgProvider<'_>,
    cancel: &CancellationToken,
    report: &mut Report<'_>,
    arena: &Arena,
    seed: &SemanticProcedureValue,
    needs: &Needs<'_>,
    mut project: Option<&mut LiveProjection<'_>>,
) -> Option<Summaries> {
    let mut semantic = account.semantic.borrow_mut();
    let mut order: Vec<usize> = (0..arena.procedures.len()).collect();
    // The seed's file window comes first so the seed is summarized whenever
    // any budget remains.
    let seed_file = arena.procedures[0].file.clone();
    order.sort_by(|left, right| {
        let key = |index: &usize| {
            let file = &arena.procedures[*index].file;
            (*file != seed_file, file.clone(), *index)
        };
        key(left).cmp(&key(right))
    });
    let mut summaries: Vec<Option<ProcedureSummary>> =
        (0..arena.procedures.len()).map(|_| None).collect();
    let mut states = 0usize;
    let mut truncation = Truncation::None;
    let mut previous_file: Option<ProjectFile> = None;
    // One name memo per query, shared by every procedure it analyzes. A refused
    // required admission, here or in a walk, asks the memo to give back
    // everything it holds; it then stays off for the rest of the query.
    let memo = std::rc::Rc::new(super::calls::CallMemo::default());
    account.set_optional_yield(Some({
        let memo = std::rc::Rc::clone(&memo);
        std::rc::Rc::new(move |account, semantic| memo.yield_all(account, semantic))
    }));
    for index in order {
        if matches!(truncation, Truncation::Cancelled) {
            break;
        }
        if cancel.is_cancelled() {
            report.cancel();
            return None;
        }
        let entry = &arena.procedures[index];
        // A new file starts a new window: the previous file's artifacts are
        // released when no emitted row or sibling operand holds a handle.
        if previous_file
            .as_ref()
            .is_some_and(|file| *file != entry.file)
        {
            semantic.release_unreferenced_artifacts();
            // Acquiring the new window reserves its artifacts again, and a
            // refusal there is cached. The memo is an optional cache, so its
            // per-file indexes give their residency back first, and rebuild for
            // whichever file needs them. The name answers stay: an answer is
            // still the answer, and re-asking it per file would repeat the
            // workspace search for common names once per file.
            memo.yield_file_indexes(account, &mut semantic);
        }
        previous_file = Some(entry.file.clone());
        let Some(value) = arena.live(&mut semantic, seed, index) else {
            report.partial(brokk_bifrost_core::bounded_prose!(
                "guarded-paths could not re-acquire {} to analyze it",
                entry.name
            ));
            if index == 0 {
                return None;
            }
            continue;
        };
        let mut selection_incomplete: Vec<String> = value
            .exact_selection_incomplete_reason()
            .into_iter()
            .collect();
        #[cfg(test)]
        if FORCE_SELECTION_GAP.with(std::cell::Cell::get)
            || FORCE_SELECTION_GAP_OF.with(|name| name.borrow().as_deref() == Some(&entry.name))
        {
            selection_incomplete.push("coverage: forced partial materialization".to_owned());
        }
        let file_identities = if needs.exit_payloads {
            if semantic
                .contract_case_identities_for(value.file())
                .is_none()
            {
                let syntax = match super::super::language_rules::selected_syntax(
                    analyzer,
                    value.file(),
                    value.source_text(),
                ) {
                    Ok(syntax) => syntax,
                    Err(failure) => {
                        for diagnostic in failure.diagnostics {
                            push_once(report.diagnostics, report.sink, diagnostic);
                        }
                        report.partial(brokk_bifrost_core::bounded_prose!(
                            "contract-cases could not acquire Rust syntax for {}",
                            entry.name
                        ));
                        if index == 0 {
                            return None;
                        }
                        continue;
                    }
                };
                let Some(identities) = super::identities::FileIdentities::build(
                    analyzer,
                    token,
                    value.file(),
                    &syntax,
                    value.source_text(),
                    cancel,
                ) else {
                    report.cancel();
                    return None;
                };
                if semantic
                    .retain_contract_case_identities(value.file().clone(), identities)
                    .is_err()
                {
                    report.budget(
                        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                        budget_prose!(
                            "contract-cases could not retain Rust identities for {}",
                            entry.name
                        ),
                        exhausted_root(
                            rel_path_string(&entry.file),
                            entry.wire_id.clone(),
                            "guarded_paths/retained_bytes",
                            0,
                            0,
                        ),
                    );
                    if index == 0 {
                        return None;
                    }
                    continue;
                }
            }
            semantic.contract_case_identities_for(value.file())
        } else {
            None
        };
        if file_identities
            .as_ref()
            .is_some_and(|identities| !identities.variant_hook_available)
        {
            report.partial(brokk_bifrost_core::bounded_prose!(
                "contract-cases could not prove Rust standard constructors in {}",
                rel_path_string(&entry.file)
            ));
        }
        let mut analysis_bytes = 0;
        let mut analysis = match analyze_procedure(
            analyzer,
            token,
            &value,
            &memo.names,
            cancel,
            file_identities.as_deref(),
            &mut |residency, bytes| match residency {
                super::calls::Residency::Required => {
                    // Optional admission first: it neither marks the query
                    // execution dependent nor evicts. Refused, the memo yields
                    // and the required admission asks once more.
                    let mut admitted = account.try_admit_using(&mut semantic, bytes);
                    if !admitted {
                        account.yield_optional(&mut semantic);
                        admitted = account.admit_using(&mut semantic, bytes);
                    }
                    if admitted {
                        analysis_bytes += bytes;
                    }
                    admitted
                }
                // A memo entry outlives the procedure: it is charged as
                // guarded-paths residency, kept until the memo drops with the
                // query's summaries, and its refusal is silent.
                super::calls::Residency::Optional(entry) => {
                    #[cfg(test)]
                    let refused = super::calls::REFUSE_MEMO.with(std::cell::Cell::get);
                    #[cfg(not(test))]
                    let refused = false;
                    let admitted = !refused
                        && !memo.off.get()
                        && account.try_admit_using(&mut semantic, bytes);
                    if admitted {
                        memo.charged(entry, bytes);
                    }
                    admitted
                }
            },
        ) {
            Ok(analysis) => analysis,
            Err(AnalysisStop::Cancelled) => {
                report.cancel();
                return None;
            }
            Err(AnalysisStop::Budget(detail)) => {
                account.release_using(&mut semantic, analysis_bytes);
                report.budget(
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    budget_prose!("guarded-paths exhausted its control-flow work budget: {detail}"),
                    exhausted_root(
                        rel_path_string(&entry.file),
                        entry.wire_id.clone(),
                        "cfg/work",
                        0,
                        0,
                    ),
                );
                if index == 0 {
                    return None;
                }
                continue;
            }
            Err(AnalysisStop::Invalid(detail)) => {
                account.release_using(&mut semantic, analysis_bytes);
                report.partial(brokk_bifrost_core::bounded_prose!(
                    "guarded-paths saw an invalid control-flow node: {detail}"
                ));
                if index == 0 {
                    return None;
                }
                continue;
            }
        };
        // A value transfer's `write` port includes `let` initializers.
        if needs.port == Some(ValueTransferPort::Write)
            && super::events::shape_write_port_events(&mut analysis, cancel).is_err()
        {
            report.cancel();
            return None;
        }
        // Every live gap that hides something makes a value transfer's answer
        // incomplete, whatever its port.
        let live_gaps = if needs.port.is_some() {
            Some(super::events::live_gaps(&analysis))
        } else {
            None
        };
        // The listing cap is a fixed function of the procedure, not an
        // execution budget: the rows stay open and the answer is content
        // incomplete, named per procedure because the gap frontiers are not.
        // The declaration's start line and column tell apart same-named
        // methods of one file, as the row's procedure range does. A message
        // that overflows keeps the typed counts in its summary, the bounded
        // procedure id and coordinates in its context, and the file and name
        // as whole detail records, each kept or counted as omitted.
        if let Some(gaps) = live_gaps.as_ref().filter(|gaps| gaps.omitted > 0) {
            let cap = super::events::GAP_FRONTIER_CAP;
            let omitted = gaps.omitted;
            let path = rel_path_string(&entry.file);
            let start = analysis.procedure.public().range;
            let (line, column) = (start.start_line, start.start_column);
            report.partial(
                brokk_bifrost_core::bounded_output::bounded_diagnostic_items_with_summary(
                    format_args!(
                        "value-transfers listed only the first {cap} live semantic gaps of {} at {path}:{line}:{column}: {omitted} more are not listed",
                        entry.name
                    ),
                    &format!(
                        "value-transfers listed only the first {cap} live semantic gaps of a procedure: {omitted} more are not listed"
                    ),
                    format_args!("{} {line}:{column}", entry.wire_id),
                    [path.as_str(), entry.name.as_str()],
                ),
            );
        }

        if let Some(gap) = &analysis.syntax_gap {
            selection_incomplete.push(gap.reason.clone());
            for diagnostic in &gap.diagnostics {
                push_once(report.diagnostics, report.sink, diagnostic.clone());
            }
        }
        if let Some(cells) = analysis.reaching_skipped {
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "guarded-paths skipped the reaching definitions of {}: {cells} point-by-definition cells did not fit resident memory",
                    entry.name
                ),
                exhausted_root(
                    rel_path_string(&entry.file),
                    entry.wire_id.clone(),
                    "guarded_paths/reaching_cells",
                    cells,
                    0,
                ),
            );
        }
        if needs.exit_payloads {
            let diverging: Vec<_> = analysis.control.diverging_points().collect();
            for (point, kind) in diverging {
                match kind {
                    super::control::DivergenceKind::StdMacro(
                        super::control::StdDivergingMacro::Panic
                        | super::control::StdDivergingMacro::Unreachable
                        | super::control::StdDivergingMacro::Todo
                        | super::control::StdDivergingMacro::Unimplemented
                        | super::control::StdDivergingMacro::AssertFalse,
                    ) => {
                        debug_assert!(analysis.events.iter().any(|event| event.point == point
                            && event.kind == GuardedPathEventKind::Raise));
                    }
                    super::control::DivergenceKind::NeverReturningCall => {
                        let call = analysis
                            .sem
                            .call_sites()
                            .iter()
                            .find(|call| call.point == point)
                            .expect("divergence names its call");
                        let effect = analysis.sem.point(point).expect("divergence point exists").events.iter().position(|event| matches!(event.effect, crate::analyzer::semantic::SemanticEffect::Invoke { call_site } if call_site == call.id)).expect("divergence call has its invoke");
                        let event_index = analysis.events.len();
                        analysis.events.push(super::analysis::Event {
                            kind: GuardedPathEventKind::Raise,
                            point,
                            index: effect,
                            call_site: Some(call.id),
                            source: call.source,
                            raise: None,
                            target_or_place: None,
                            operands: Vec::new(),
                            async_mode: None,
                            exit_or_panic_origin: Some("never_returning_call".to_owned()),
                            opens: Vec::new(),
                            omitted_expansion: false,
                            error_propagation: false,
                            fallthrough: false,
                            continuation_opens: Vec::new(),
                        });
                        analysis.point_events[point.index()].push(event_index);
                    }
                }
            }
            let point = analysis.control.normal_exit_point();
            if analysis.control.live(point)
                && analysis.sem.point(point).is_some_and(|end| {
                    !end.events.iter().any(|effect| {
                        matches!(
                            effect.effect,
                            crate::analyzer::semantic::SemanticEffect::ProcedureReturn { .. }
                        )
                    })
                })
            {
                let end = analysis.sem.point(point).expect("normal exit exists");
                let event_index = analysis.events.len();
                analysis.events.push(super::analysis::Event {
                    kind: GuardedPathEventKind::Return,
                    point,
                    index: end.events.len(),
                    call_site: None,
                    source: end.source,
                    raise: None,
                    target_or_place: None,
                    operands: Vec::new(),
                    async_mode: None,
                    exit_or_panic_origin: Some("fallthrough".to_owned()),
                    opens: Vec::new(),
                    omitted_expansion: false,
                    error_propagation: false,
                    fallthrough: true,
                    continuation_opens: Vec::new(),
                });
                analysis.point_events[point.index()].push(event_index);
            }
        }
        for event in &analysis.events {
            for (kind, detail) in &event.continuation_opens {
                if *kind == GuardedPathOpenKind::BudgetExceeded {
                    report.budget(
                        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                        budget_prose!("guarded-paths {}: {detail}", entry.name),
                        exhausted_root(
                            rel_path_string(&entry.file),
                            entry.wire_id.clone(),
                            "guarded_paths/never_return_check",
                            0,
                            0,
                        ),
                    );
                }
            }
        }
        let selected = analysis
            .events
            .iter()
            .map(|event| needs.event(index, event.kind, event.call_site))
            .collect();
        // Reserve the per-point held-change tables before building them.
        let held_index_bytes = super::held::HeldContext::index_estimate(&analysis);
        let mut held_admitted = account.try_admit_using(&mut semantic, held_index_bytes);
        if !held_admitted {
            account.yield_optional(&mut semantic);
            held_admitted = account.admit_using(&mut semantic, held_index_bytes);
        }
        if !held_admitted {
            account.release_using(&mut semantic, analysis_bytes);
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "guarded-paths resident memory refused the held-change tables of {}",
                    entry.name
                ),
                exhausted_root(
                    rel_path_string(&entry.file),
                    entry.wire_id.clone(),
                    "guarded_paths/retained_bytes",
                    0,
                    0,
                ),
            );
            if index == 0 {
                return None;
            }
            continue;
        }
        analysis_bytes += held_index_bytes;
        // Build and resolve the required held data before any optional index
        // can occupy the procedure's remaining resident budget.
        let held = super::held::HeldContext::build(&analysis, cancel);
        if cancel.is_cancelled() {
            report.cancel();
            return None;
        }
        let mut identities = HashMap::default();
        for (call, extracted) in held.identity_calls() {
            let identity = guard_identity::resolve(
                analyzer,
                &mut semantic,
                provider,
                &value,
                &analysis,
                call,
                extracted,
            );
            if let GuardIdentity::Unknown(reason) = &identity {
                report.partial(brokk_bifrost_core::bounded_prose!(
                    "guarded-paths: SemanticGap: a lock-style acquisition in {} has no resolved guard identity: {reason}",
                    entry.name
                ));
            }
            identities.insert(call, identity);
        }
        #[cfg(test)]
        {
            traverse::VALUE_INDEX_PRE_BYTES.with(|count| count.set(account.retained_for_test()));
            traverse::VALUE_HELD_INDEX_BYTES.with(|count| count.set(held_index_bytes));
        }
        let mut index_bytes = 0usize;
        let mut index_refused = false;
        if analysis
            .build_conditional_index(cancel, &mut |bytes| {
                // The test-only extra charge deterministically models a larger
                // optional index in a real constrained resident pool.
                #[cfg(test)]
                let bytes = bytes
                    .saturating_add(traverse::VALUE_INDEX_EXTRA_BYTES.with(std::cell::Cell::get));
                #[cfg(test)]
                traverse::VALUE_INDEX_REQUEST_BYTES.with(|count| count.set(bytes));
                #[cfg(test)]
                let within_headroom =
                    traverse::VALUE_INDEX_HEADROOM.with(|limit| bytes <= limit.get());
                #[cfg(not(test))]
                let within_headroom = true;
                let admitted = within_headroom && account.try_admit_using(&mut semantic, bytes);
                if admitted {
                    index_bytes = bytes;
                } else {
                    index_refused = true;
                    #[cfg(test)]
                    traverse::VALUE_INDEX_REFUSALS.with(|count| count.set(count.get() + 1));
                }
                admitted
            })
            .is_none()
        {
            account.release_using(&mut semantic, analysis_bytes + index_bytes);
            report.cancel();
            return None;
        }
        if index_refused {
            match analysis.has_possible_conditional_candidate(cancel) {
                Some(true) => semantic.mark_execution_dependent(),
                Some(false) => {}
                None => {
                    account.release_using(&mut semantic, analysis_bytes + index_bytes);
                    report.cancel();
                    return None;
                }
            }
        }
        let mut conditional_index = analysis.conditional_index.take();
        if conditional_index
            .as_ref()
            .is_some_and(|index| !index.has_candidates())
        {
            conditional_index = None;
            account.release_using(&mut semantic, index_bytes);
            index_bytes = 0;
        }
        // The payload index is required for contract cases; the conditional
        // index is optional. Reserve the payload first, giving up the optional
        // index when both do not fit, and release this procedure's charges
        // before skipping it so later procedures are not refused.
        if needs.exit_payloads {
            let payload_bytes = analysis
                .sem
                .points()
                .iter()
                .map(|point| point.events.len())
                .sum::<usize>()
                .saturating_mul(192)
                .saturating_add(analysis.sem.points().len().saturating_mul(64))
                .saturating_add(analysis.sem.values().len().saturating_mul(128))
                // One slot per semantic gap covers the custom-dispatch point set,
                // and the 64 bytes per point cover the per-loop call table, which
                // holds one flag per loop region (at most one per point).
                .saturating_add(analysis.sem.gaps().len().saturating_mul(32));
            let mut admitted = account.admit_using(&mut semantic, payload_bytes);
            if !admitted && conditional_index.is_some() {
                // A dropped index with candidates leaves the answer execution
                // dependent, exactly as a refused index does above.
                conditional_index = None;
                account.release_using(&mut semantic, index_bytes);
                index_bytes = 0;
                semantic.mark_execution_dependent();
                admitted = account.admit_using(&mut semantic, payload_bytes);
            }
            if !admitted {
                account.release_using(&mut semantic, analysis_bytes + index_bytes);
                report.budget(
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                    budget_prose!(
                        "contract-cases could not retain the payload index of {}",
                        entry.name
                    ),
                    exhausted_root(
                        rel_path_string(&entry.file),
                        entry.wire_id.clone(),
                        "guarded_paths/retained_bytes",
                        0,
                        0,
                    ),
                );
                if index == 0 {
                    return None;
                }
                continue;
            }
            analysis_bytes += payload_bytes;
        }
        states = states.saturating_add(analysis.conditional_index_work);
        let mut builder = RowBuilder::with_held(&analysis, cancel, selected, held, None);
        builder.set_conditional_index(conditional_index, index_bytes);
        if needs.exit_payloads {
            let identities = file_identities.clone().unwrap_or_default();
            let Some(context) = super::payload::PayloadContext::new(
                &analysis,
                identities,
                cancel,
                needs.callee_substitution,
                needs.port,
            ) else {
                report.cancel();
                return None;
            };
            let mut blockers = context.index.slice_points.clone();
            // The families memo keys (branch, join) independently of filtered fallthrough reach.
            blockers.extend(
                analysis
                    .sem
                    .points()
                    .iter()
                    .filter(|point| {
                        point.events.iter().any(|event| {
                            matches!(
                                event.effect,
                                crate::analyzer::semantic::SemanticEffect::ProcedureReturn { .. }
                            )
                        })
                    })
                    .map(|point| point.id),
            );
            builder.set_fold_blockers(blockers);
            builder.payload = Some(context);
        }
        #[cfg(test)]
        if !needs.exit_payloads {
            builder.set_fold_blockers(
                analysis
                    .events
                    .iter()
                    .filter(|event| {
                        super::traverse::FOLD_BLOCKER_TARGETS.with(|targets| {
                            event
                                .target_or_place
                                .as_ref()
                                .is_some_and(|target| targets.borrow().contains(target))
                        })
                    })
                    .map(|event| event.point)
                    .collect(),
            );
        }
        builder.set_guard_identities(identities);
        // A value transfer's rows take these from the one procedure-level set
        // the row finalizer applies, not from the path builder.
        if needs.port.is_none() {
            builder.set_selection_incomplete(selection_incomplete.clone());
        }
        if index == 0
            && let Some(project) = project.as_deref_mut()
        {
            let stop = project(&mut builder, &mut semantic, account);
            truncation = merge_truncation(truncation, stop);
            match stop {
                Truncation::None => {}
                Truncation::Cancelled => report.cancel(),
                Truncation::BudgetRefused => report.budget(
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                    budget_prose!("guarded-paths resident admission refused a live projection"),
                    exhausted_root(
                        rel_path_string(&entry.file),
                        entry.wire_id.clone(),
                        "guarded_paths/retained_bytes",
                        0,
                        0,
                    ),
                ),
            }
        }
        let sem = analysis.sem;
        let mut rejected_fallthrough = false;
        let mut events = Vec::with_capacity(analysis.events.len());
        let mut classification: Vec<_> = selection_incomplete
            .iter()
            .map(|reason| (GuardedPathOpenKind::SemanticGap, reason.clone()))
            .collect();
        classification.extend(live_gaps.iter().flat_map(|gaps| {
            gaps.always
                .iter()
                .map(|(detail, _)| (GuardedPathOpenKind::SemanticGap, detail.clone()))
        }));
        if let Some(payload) = &builder.payload {
            classification.extend(
                payload
                    .seed_opens
                    .iter()
                    .map(|(kind, detail, _)| (*kind, detail.clone())),
            );
        }
        for position in 0..analysis.events.len() {
            #[cfg(test)]
            let event_index = if super::traverse::REVERSE_EVENT_ORDER.with(std::cell::Cell::get) {
                analysis.events.len() - 1 - position
            } else {
                position
            };
            #[cfg(not(test))]
            let event_index = position;
            let event = &analysis.events[event_index];
            classification.extend(event.opens.iter().cloned());
            // A budget stop of a never-return check is operational and is
            // reported below, whatever the event filter keeps; the rest are
            // content gaps.
            classification.extend(
                event
                    .continuation_opens
                    .iter()
                    .filter(|(kind, _)| *kind != GuardedPathOpenKind::BudgetExceeded)
                    .cloned(),
            );
            let mut facts = EventFacts {
                kind: event.kind,
                call_site: event.call_site,
                async_mode: event.async_mode,
                point: event.point.index() as u32,
                index: event.index as u32,
                detail: None,
            };
            if needs.event(index, event.kind, event.call_site)
                && !matches!(truncation, Truncation::Cancelled)
            {
                let anchor = std::rc::Rc::new(builder.budget_anchor(event_index));
                let anchor_bytes = estimate_bytes(&anchor);
                let record = builder.event_record(event_index);
                let (continuation, continuation_open) = builder.continuation(event_index);
                let located = !super::analysis::mapping_is_synthetic(sem, event.source);
                let resumes = needs.resumes(index, event.call_site).then(|| {
                    let call = event.call_site.and_then(|site| sem.call_site(site));
                    (
                        call.and_then(|call| match analysis.control.normal_continuation(call) {
                            ControlContinuation::Target(point) => {
                                Some(builder.resumption_at(point))
                            }
                            _ => None,
                        }),
                        call.and_then(|call| {
                            match analysis.control.exceptional_continuation(call) {
                                ControlContinuation::Target(point) => {
                                    Some(builder.exceptional_resumption_at(point))
                                }
                                _ => None,
                            }
                        }),
                    )
                });
                let mut detail = EventDetail {
                    record,
                    site: (event.kind == GuardedPathEventKind::Call)
                        .then(|| {
                            event
                                .call_site
                                .map(|_| builder.site_ref(event.source, event.call_site))
                        })
                        .flatten(),
                    continuation,
                    continuation_open,
                    exit_after: builder.exit_after(event_index),
                    location: located.then(|| {
                        (
                            analysis.procedure.file().clone(),
                            analysis.span_of(event.source),
                        )
                    }),
                    parts: Vec::new(),
                    anchor,
                    resumes,
                };
                let report_refusal = |report: &mut Report<'_>| {
                    report.budget(
                        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                        budget_prose!(
                            "guarded-paths resident admission refused event ({:?}, {:?})",
                            detail.record.file,
                            detail.record.range
                        ),
                        exhausted_root(
                            rel_path_string(&entry.file),
                            entry.wire_id.clone(),
                            "guarded_paths/retained_bytes",
                            0,
                            0,
                        ),
                    );
                };
                // Reserve an anchor and the event header before enumerating any paths.
                if !builder.admit_required_for_event(
                    account,
                    &mut semantic,
                    estimate_event_detail_bytes(&detail) + anchor_bytes,
                ) {
                    report_refusal(report);
                    events.push(facts);
                    continue;
                }
                let mut parts = Vec::new();
                let mut path_bytes = 0;
                let reaches = if event.fallthrough {
                    builder.fallthrough_reverse_reach()
                } else {
                    builder.reverse_reach(event.point)
                };
                let mut found = match &reaches {
                    Some(reaches) => builder.visit_local_paths(
                        traverse::WitnessTarget::Event(event_index),
                        reaches,
                        &mut states,
                        &mut semantic,
                        account,
                        |_, part, bytes, _, _| {
                            path_bytes += bytes;
                            parts.push(std::rc::Rc::new(part));
                            Ok(())
                        },
                    ),
                    None => Truncation::Cancelled,
                };
                if needs.exit_payloads && cancel.is_cancelled() {
                    account.release_using(&mut semantic, path_bytes);
                    path_bytes = 0;
                    parts.clear();
                    found = Truncation::Cancelled;
                    report.cancel();
                }
                #[cfg(test)]
                if let (Truncation::None, Some(reaches)) = (found, &reaches) {
                    builder.check_family_oracle(event_index, reaches, &parts);
                }
                if found == Truncation::BudgetRefused {
                    parts = vec![std::rc::Rc::clone(&detail.anchor)];
                    account.release_using(&mut semantic, path_bytes);
                    path_bytes = 0;
                    report_refusal(report);
                }
                if event.fallthrough
                    && found != Truncation::BudgetRefused
                    && !parts.is_empty()
                    && builder.payload.as_ref().is_some_and(|payload| {
                        matches!(
                            payload.return_type,
                            super::payload::ReturnType::NonUnit
                                | super::payload::ReturnType::StdResult
                                | super::payload::ReturnType::StdOption
                        )
                    })
                {
                    rejected_fallthrough = true;
                    report.partial(brokk_bifrost_core::bounded_prose!("exit payloads: a path to the body end of {} has a proven non-unit return type; an unmodeled divergence may be present", entry.name));
                    account.release_using(&mut semantic, path_bytes);
                    parts.clear();
                }
                truncation = merge_truncation(truncation, found);
                debug_assert!(
                    {
                        let mut keys: Vec<&[u32]> =
                            parts.iter().map(|part| part.identity_key()).collect();
                        keys.sort_unstable();
                        keys.windows(2).all(|pair| pair[0] != pair[1])
                    },
                    "two families of one event share an identity key"
                );
                detail.parts = parts;
                facts.detail = Some(detail);
            }
            events.push(facts);
        }
        #[cfg(test)]
        if super::traverse::REVERSE_EVENT_ORDER.with(std::cell::Cell::get) {
            events.reverse();
        }
        builder.release_family_memo(account, &mut semantic);
        account.release_using(&mut semantic, analysis_bytes);
        let mut inputs = if needs.port == Some(ValueTransferPort::Input) && index == 0 {
            super::payload::input_ports(&builder)
        } else {
            Vec::new()
        };
        let mut procedure_open: Vec<ProcedureOpen> = match &live_gaps {
            Some(gaps) => selection_incomplete
                .iter()
                .map(|reason| ProcedureOpen {
                    kind: GuardedPathOpenKind::SemanticGap,
                    detail: reason.clone(),
                    range: None,
                })
                .chain(gaps.always.iter().map(|(detail, span)| ProcedureOpen {
                    kind: GuardedPathOpenKind::SemanticGap,
                    detail: detail.clone(),
                    range: span.as_ref().map(|span| builder.range_of(span)),
                }))
                .collect(),
            None => Vec::new(),
        };
        // Empty parts alone cannot distinguish a rejected route from an
        // unreachable body end. Keep the gap on the entire return set.
        if rejected_fallthrough && needs.port == Some(ValueTransferPort::Return) {
            procedure_open.push(ProcedureOpen {
                kind: GuardedPathOpenKind::SemanticGap,
                detail: "a path to a non-unit body end may reflect unmodeled divergence".to_owned(),
                range: None,
            });
        }
        // The formals and the gaps outlive the procedure with its summary, so
        // they are charged like the events; a refusal is a reported budget stop.
        let input_bytes = inputs.capacity() * std::mem::size_of::<super::payload::InputPort>()
            + inputs
                .iter()
                .map(super::payload::InputPort::heap_bytes)
                .sum::<usize>()
            + procedure_open
                .iter()
                .map(|open| open.detail.capacity() + 64)
                .sum::<usize>();
        #[cfg(test)]
        let refused = REFUSE_RETENTION.with(std::cell::Cell::get);
        #[cfg(not(test))]
        let refused = false;
        if input_bytes > 0 && (refused || !account.admit_using(&mut semantic, input_bytes)) {
            inputs = Vec::new();
            // The gap evidence is gone with them: every row of the procedure
            // is open, with one small frontier that is never refused.
            procedure_open = vec![ProcedureOpen {
                kind: GuardedPathOpenKind::BudgetExceeded,
                detail: "the live semantic gaps of this procedure could not be retained within the resident budget".to_owned(),
                range: None,
            }];
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "guarded-paths could not retain the formals or gaps of {}",
                    entry.name
                ),
                exhausted_root(
                    rel_path_string(&entry.file),
                    entry.wire_id.clone(),
                    "guarded_paths/retained_bytes",
                    0,
                    0,
                ),
            );
        }
        summaries[index] = Some(ProcedureSummary {
            control_changed: analysis.control.control_changed(),
            reference: builder.procedure_ref(),
            events,
            classification,
            inputs,
            procedure_open,
        });
    }
    // The memo drops with the summaries; its residency is released with it.
    // The memo drops with the summaries; whatever it still holds is released.
    account.set_optional_yield(None);
    memo.yield_all(account, &mut semantic);
    Some(Summaries {
        summaries,
        states,
        truncation,
    })
}

/// Cancellation ends the walk; resident refusal collapses only its event.
pub(super) fn merge_truncation(current: Truncation, found: Truncation) -> Truncation {
    match (current, found) {
        (_, Truncation::None) => current,
        (Truncation::Cancelled, _) => current,
        (_, other) => other,
    }
}
