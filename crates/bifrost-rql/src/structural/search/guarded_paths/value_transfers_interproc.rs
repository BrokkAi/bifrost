//! Value transfers through calls: a call result the remaining depth allows
//! entering is replaced by what the callees return, mapped back to the actuals
//! of that call, and the procedure's own rows are composed with them.
//!
//! The walk is outgoing from the seed. For each row whose origin is a call
//! result, the call is resolved by the ICFG provider (`interproc::resolve_call`
//! and its caps). Only proven synchronous workspace bodies are entered, one
//! row set per proven target; every other outcome keeps the row open with the
//! dispatch finding that explains it. A callee's own `return` rows are computed
//! the same way one level lower, once per call that needs them. A
//! callee row that ends at a formal of the callee is continued in the caller
//! through the argument row of that actual; a row that ends at a literal or at
//! a boundary is the caller row's new origin. Nothing here closes a row that
//! was open: a composed row carries every frontier of the caller row (without
//! the origin stop it replaces), the callee row and the argument row.

use super::interproc::{
    Arena, CallerEdge, MAX_CHAINS, ProvenTransfer, Report, actual_position, plan_incoming,
    proven_transfer, resolve_call,
};
use super::value_transfers::{
    ActualSelector, Ambient, Cut, FrontierAt, ROW_TRANSFER_CAP, RowSet, Selected, SummaryCause,
    TransferDraft, bindings_bytes, callee_drafts, held_bytes, push_open_at, refused_past_cap,
    row_bytes,
};
use super::*;
use crate::analyzer::semantic::{CallSiteId, DurableProcedureKey};
use brokk_bifrost_rql_api::structural::results::{
    CONTRACT_PLACE_PATH_CAP, ContractPort, ValueTransferEndpointKind, ValueTransferProof,
    ValueTransferStep, ValueTransferTag,
};
use std::cell::{Cell, RefCell};

/// The most actuals traced inside one another in a caller's own frame, which
/// no depth bounds: `let x = id(x);` repeated reaches it.
const MAX_ACTIVE_ACTUALS: usize = 16;

/// The nested exit summaries one walk may build for callees and actuals.
const MAX_NESTED_SUMMARIES: usize = 256;

#[cfg(test)]
thread_local! {
    pub(super) static REASON_CAP: Cell<usize> = const { Cell::new(MAX_REASONS) };
    /// The nested-summary cap, lowered by a test to reach it.
    pub(super) static NESTED_SUMMARY_CAP: Cell<usize> = const { Cell::new(MAX_NESTED_SUMMARIES) };
    /// The intermediate row allowance, lowered by a test to reach it.
    pub(super) static ROW_ALLOWANCE: Cell<usize> = const { Cell::new(MAX_CHAINS) };
    /// Test hook: a call with one proven target is entered through that target
    /// twice, as two dispatch targets.
    pub(super) static ENTER_TARGET_TWICE: Cell<bool> = const { Cell::new(false) };
    pub(super) static BINDING_EVENTS: std::cell::RefCell<Vec<&'static str>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Test hook: every pairing of a caller route with an actual is a contradiction.
    pub(super) static FORCE_CONTRADICTION: Cell<bool> = const { Cell::new(false) };
    /// Test hook: every call's dispatch has an open of its own.
    pub(super) static EXTRA_DISPATCH_OPEN: Cell<bool> = const { Cell::new(false) };
    /// Test hook: the working charge for an entered target's bindings is refused.
    pub(super) static REFUSE_BINDING_CHARGE: Cell<bool> = const { Cell::new(false) };
}

fn refuse_binding_charge() -> bool {
    #[cfg(test)]
    let refuse = REFUSE_BINDING_CHARGE.with(Cell::get);
    #[cfg(not(test))]
    let refuse = false;
    refuse
}

fn nested_summary_cap() -> usize {
    #[cfg(test)]
    let cap = NESTED_SUMMARY_CAP.with(Cell::get);
    #[cfg(not(test))]
    let cap = MAX_NESTED_SUMMARIES;
    cap
}

/// The rows the walk may compose or collect in between, its own allowance: only
/// the rows emitted at the seed count toward the pipeline row limit.
fn row_allowance() -> usize {
    #[cfg(test)]
    let allowance = ROW_ALLOWANCE.with(Cell::get);
    #[cfg(not(test))]
    let allowance = MAX_CHAINS;
    allowance
}

struct Walk<'w, 'a, 's, 'q> {
    ambient: &'w Ambient<'w>,
    engine: &'w Engine<'a, 's, 'q>,
    /// The query's budget, which caller discovery spends.
    budget: RefCell<&'w mut CodeQueryExecutionBudget>,
    allowance: usize,
    /// The cut that ended composition, once one did: nothing is entered after.
    exhausted: Cell<Option<Cut>>,
    /// The cut diagnostic is reported once.
    cut_reported: Cell<bool>,
    /// The actuals being traced, so one that reaches itself again is a
    /// recurrence and not an endless walk.
    active: RefCell<Vec<(DurableProcedureKey, ActualSelector)>>,
    composed: Cell<usize>,
    /// The nested exit summaries built so far, which `MAX_NESTED_SUMMARIES` bounds.
    summaries: Cell<usize>,
    /// A nested summary was cancelled: the walk returns no rows.
    cancelled: Cell<bool>,
}

/// Replace each row of `procedure` whose origin is a call result by the rows
/// its callees return, to `depth` frames. `seed` is the procedure's own rows at
/// `depth`; the result is every row, entered or not. A cut of the seed's rows,
/// or of any set composed into them, is reported once and marked on each row.
pub(super) fn enter_callees(
    ambient: &Ambient<'_>,
    report: &mut Report<'_>,
    engine: &Engine<'_, '_, '_>,
    budget: &mut CodeQueryExecutionBudget,
    procedure: &SemanticProcedureValue,
    depth: u8,
    seed: RowSet,
) -> Vec<TransferDraft> {
    let walk = Walk {
        ambient,
        engine,
        budget: RefCell::new(budget),
        allowance: row_allowance(),
        exhausted: Cell::new(None),
        cut_reported: Cell::new(false),
        active: RefCell::new(Vec::new()),
        composed: Cell::new(0),
        summaries: Cell::new(0),
        cancelled: Cell::new(false),
    };
    let mut cut = seed.cut;
    if let Some(cut) = cut {
        walk.report_collected_cut(report, cut, procedure);
    }
    let mut chain = vec![procedure.handle.durable_key()];
    let expanded = if depth > 0 {
        walk.expand(report, procedure, seed.into_rows(), depth, &mut chain)
    } else {
        seed
    };
    // A cancelled query returns no rows: its diagnostic is the answer.
    if walk.interrupted(report) {
        return Vec::new();
    }
    cut = cut.or(expanded.cut);
    // Whatever cut a set the rows came from, every row says so.
    expanded
        .into_rows()
        .into_iter()
        .map(|row| match cut {
            Some(cut) => attach_cut(row, cut),
            None => row,
        })
        .collect()
}

/// A callee a call enters, with the frame facts a row reports.
struct Entered {
    procedure: SemanticProcedureValue,
    bindings: Vec<GuardedPathBinding>,
    /// Why the transfer into this callee is only partly proven.
    partial: Option<String>,
}

#[cfg(test)]
impl Drop for Entered {
    fn drop(&mut self) {
        if ENTER_TARGET_TWICE.get() && !self.bindings.is_empty() {
            BINDING_EVENTS.with_borrow_mut(|events| events.push("drop"));
        }
    }
}

/// What resolving one call gave.
struct Resolved {
    entered: Vec<Entered>,
    /// Why the call is not fully entered: dispatch findings, a deferred body, or
    /// no workspace body at all.
    opens: Vec<(GuardedPathOpenKind, String)>,
}

impl Walk<'_, '_, '_, '_> {
    fn expand(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        drafts: Vec<TransferDraft>,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        let mut out = RowSet::default();
        for draft in drafts {
            let callers = draft.callers_of.filter(|_| remaining > 0);
            let Some(call) = draft.enter.filter(|_| remaining > 0) else {
                let Some(formal) = callers else {
                    out.keep(draft);
                    continue;
                };
                if let Some(cut) = self.exhausted.get() {
                    out.cut = out.cut.or(Some(cut));
                    out.keep(attach_cut(draft, cut));
                } else if self.ambient.cancel.is_cancelled() || report.cancelled {
                    report.cancel();
                    out.keep(draft);
                } else {
                    // The callers' rows are new ones, admitted on their own; the
                    // input row is kept as the entry value only when no caller
                    // row replaces it.
                    let entered =
                        self.enter_callers(report, procedure, draft, formal, remaining, chain);
                    out.absorb(entered);
                }
                continue;
            };
            // A walk that ran out of allowance, or was cancelled, enters no more.
            if let Some(cut) = self.exhausted.get() {
                out.cut = out.cut.or(Some(cut));
                out.keep(attach_cut(draft, cut));
                continue;
            }
            if self.ambient.cancel.is_cancelled() || report.cancelled {
                report.cancel();
                out.keep(draft);
                continue;
            }
            // Every row the call gives is a new one, admitted on its own, except
            // the draft itself when it is the one row left: the call consumes it
            // and gives back what it does not keep.
            let entered = self.enter_call(report, procedure, draft, call, remaining, chain);
            out.absorb(entered);
        }
        out
    }

    /// Whether the query was cancelled, in a nested summary or at the token.
    fn interrupted(&self, report: &Report<'_>) -> bool {
        self.cancelled.get() || report.cancelled || self.ambient.cancel.is_cancelled()
    }

    /// Record a cut the walk itself made once: the first is the operational
    /// budget stop. Who reports each cut, so that every stop is reported once:
    /// - RowCap (collected rows), Allowance, ActualBound, Summaries and the
    ///   walk's own Retention (a charge it was refused): the walk, here.
    /// - Summary(Budget), Summary(Content) and the Retention a nested summary
    ///   or `retain_row` marked: the summary that refused or failed, which
    ///   reported its own specific diagnostic; nothing is added.
    /// - Summary(Cancelled): the query's own cancellation.
    fn report_cut(&self, report: &mut Report<'_>, cut: Cut, procedure: &SemanticProcedureValue) {
        match cut {
            Cut::Summary(SummaryCause::Budget | SummaryCause::Content) => return,
            Cut::Summary(SummaryCause::Cancelled) => {
                self.cancelled.set(true);
                report.cancel();
                return;
            }
            Cut::RowCap | Cut::Allowance | Cut::Retention | Cut::ActualBound | Cut::Summaries => {}
        }
        if !self.cut_reported.replace(true) {
            cut.report(report, procedure);
        }
    }

    /// Record a cut a set carried in from its producer. A refusal the producer
    /// marked as Retention was reported where it happened (`retain_row` or the
    /// summary's own refusal); every other cut is the walk's to report.
    fn report_collected_cut(
        &self,
        report: &mut Report<'_>,
        cut: Cut,
        procedure: &SemanticProcedureValue,
    ) {
        match cut {
            Cut::Retention => {}
            Cut::RowCap | Cut::Allowance | Cut::ActualBound | Cut::Summaries | Cut::Summary(_) => {
                self.report_cut(report, cut, procedure)
            }
        }
    }

    fn resolve(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        call: CallSiteId,
    ) -> Resolved {
        let mut resolved = Resolved {
            entered: Vec::new(),
            opens: Vec::new(),
        };
        let Some(call_row) = procedure.handle.semantics().call_site(call) else {
            resolved.opens.push((
                GuardedPathOpenKind::CalleeNotEntered,
                "the call site is not in the procedure".to_owned(),
            ));
            return resolved;
        };
        let mut guard = self.engine.account.semantic.borrow_mut();
        let semantic: &mut SemanticQueryContext<'_> = &mut guard;
        let provider = semantic.icfg_provider();
        let mut arena = Arena::new(procedure);
        let resolution = resolve_call(semantic, &provider, &mut arena, procedure, call_row, true);
        for finding in &resolution.findings {
            // An operational cause keeps its operational kind, which the tail
            // does not report a second time as content; a cancellation is the
            // query's own cancellation.
            let kind = match finding.incompleteness {
                Incompleteness::Operational(DerivationExecutionCause::Cancelled) => {
                    report.cancel();
                    GuardedPathOpenKind::BudgetExceeded
                }
                Incompleteness::Operational(_) => GuardedPathOpenKind::BudgetExceeded,
                _ => finding.kind,
            };
            if !matches!(
                finding.incompleteness,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            ) {
                report.typed(
                    finding.code,
                    finding.incompleteness,
                    brokk_bifrost_core::bounded_prose!(
                        "value-transfers: {:?}: {}",
                        finding.kind,
                        finding.detail
                    ),
                );
            }
            resolved.opens.push((kind, finding.detail.clone()));
        }
        if let Some(reason) = &resolution.deferred {
            resolved
                .opens
                .push((GuardedPathOpenKind::AsyncActivationUnproven, reason.clone()));
        }
        for callee in resolution.callees {
            let Some(index) = callee.procedure else {
                resolved.opens.push((
                    GuardedPathOpenKind::CalleeNotEntered,
                    format!("{} is not entered", callee.name),
                ));
                continue;
            };
            match arena.live(semantic, procedure, index) {
                Some(value) if is_rust(&value) => resolved.entered.push(Entered {
                    procedure: value,
                    bindings: callee.bindings,
                    partial: callee.partial,
                }),
                Some(_) => resolved.opens.push((
                    GuardedPathOpenKind::CalleeNotEntered,
                    format!("{} is not a Rust body", callee.name),
                )),
                None => resolved.opens.push((
                    GuardedPathOpenKind::IncompleteDispatch,
                    format!("the semantic artifact of {} is unavailable", callee.name),
                )),
            }
        }
        #[cfg(test)]
        if EXTRA_DISPATCH_OPEN.with(Cell::get) {
            resolved.opens.push((
                GuardedPathOpenKind::IncompleteDispatch,
                "a forced dispatch gap".to_owned(),
            ));
        }
        #[cfg(test)]
        if ENTER_TARGET_TWICE.with(Cell::get) && resolved.entered.len() == 1 {
            let again = Entered {
                procedure: resolved.entered[0].procedure.clone(),
                bindings: resolved.entered[0].bindings.clone(),
                partial: resolved.entered[0].partial.clone(),
            };
            resolved.entered.push(again);
        }
        if resolved.entered.is_empty() && resolved.opens.is_empty() {
            resolved.opens.push((
                GuardedPathOpenKind::CalleeNotEntered,
                "the call has no proven workspace callee body (external, standard or unresolved)"
                    .to_owned(),
            ));
        }
        resolved
    }

    /// The rows a call gives for `draft`, which it consumes: when the draft is
    /// the one row left to give, it is moved and kept open with the growth paid
    /// for; every other row is new and admitted on its own.
    fn enter_call(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        draft: TransferDraft,
        call: CallSiteId,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        let mut out = RowSet::default();
        match self.enter_rows(report, procedure, &draft, call, remaining, chain, &mut out) {
            Some(last) => self.keep_open(report, procedure, &mut out, draft, last),
            None => self.engine.account.release(draft.charged),
        }
        out
    }

    /// Admit the new rows a call gives for `draft` into `out`. `Some` says the
    /// draft itself is the last row, kept open for those reasons.
    #[allow(clippy::too_many_arguments)]
    fn enter_rows(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        draft: &TransferDraft,
        call: CallSiteId,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
        out: &mut RowSet,
    ) -> Option<LastRow> {
        let mut resolved = self.resolve(report, procedure, call);
        let Some(call_site) = draft.row.source.callee.clone() else {
            let mut opens = vec![(
                GuardedPathOpenKind::CalleeNotEntered,
                "the call has no reported site".to_owned(),
            )];
            opens.extend(resolved.opens.iter().cloned());
            return Some(LastRow::plain(opens));
        };
        if resolved.entered.is_empty() {
            return Some(LastRow::plain(resolved.opens));
        }
        // The bindings of each entered target are held while its callee and
        // actual summaries are built: they are working bytes, charged as the
        // target is entered and given back when it is done. A target they do not
        // fit for is not entered and stays open.
        let mut working = Working::new(self);
        let mut refused = Vec::new();
        resolved.entered.retain(|target| {
            let bytes = bindings_bytes(&target.bindings);
            let kept = !refuse_binding_charge() && self.engine.charge(bytes);
            if kept {
                working.hold(bytes);
            } else {
                refused.push(super::interproc::procedure_name(&target.procedure.handle).to_owned());
            }
            kept
        });
        if !refused.is_empty() {
            self.exhausted.set(Some(Cut::Retention));
            out.cut = out.cut.or(Some(Cut::Retention));
            self.report_cut(report, Cut::Retention, procedure);
            for name in refused {
                resolved.opens.push((
                    GuardedPathOpenKind::BudgetExceeded,
                    format!("the bindings of {name} could not be retained"),
                ));
            }
            if resolved.entered.is_empty() {
                return Some(LastRow::plain(resolved.opens));
            }
        }
        let call_row = procedure
            .handle
            .semantics()
            .call_site(call)
            .expect("the call resolved");
        // Each entered target stands alone: it gives its own composed rows, or its
        // own open row with its own reasons, whatever the other targets gave.
        let targets = resolved.entered.len();
        let multi = targets > 1;
        for (ordinal, target) in resolved.entered.into_iter().enumerate() {
            let target = &target;
            // The previous target is done: its bindings are not held any more.
            working.release_before(ordinal);
            let key = target.procedure.handle.durable_key();
            if chain.contains(&key) {
                if !self.admit(report, procedure, out, || {
                    let row = recurrence(draft, &target.procedure, &resolved.opens);
                    distinct_target(row, ordinal, multi, None)
                }) {
                    return None;
                }
                continue;
            }
            let before = out.len();
            // A pair the caller row's route rules out is a sound negative for this
            // target, but only against a set no cut touched: an omitted route could
            // supply the origin.
            let mut contradicted = false;
            let mut target_open = resolved.opens.clone();
            // What a callee that returns without a written operand leaves open (that
            // return is a route with no row), and the caller route a discarded
            // contradiction leaves open when the actual's set is not proven
            // complete: reasons for one more open row, whatever rows the target has.
            let mut unit_opens: Vec<(GuardedPathOpenKind, String)> = Vec::new();
            let mut reasons = Reasons::default();
            chain.push(key);
            let callee_rows = Owned::new(
                self,
                self.rows_of(
                    report,
                    &target.procedure,
                    ValueTransferPort::Return,
                    remaining - 1,
                    None,
                    chain,
                ),
            );
            chain.pop();
            if self.interrupted(report) {
                return None;
            }
            let mut extra = resolved.opens.clone();
            if let Some(cut) = callee_rows.cut {
                out.cut = out.cut.or(Some(cut));
                extra.push(cut.open());
                target_open.push(cut.open());
            }
            let name = super::interproc::procedure_name(&target.procedure.handle);
            // A contradiction through this callee is a sound negative only if its
            // own set is all the routes there are.
            let callee_complete = callee_rows.cut.is_none()
                && callee_rows.procedure_open.is_empty()
                && callee_rows.rows().iter().all(|row| row.row.complete);
            let mut callee_reasons_added = false;
            if callee_rows.unit_returns > 0 {
                unit_opens.push((
                    GuardedPathOpenKind::CalleeNotEntered,
                    format!("{name} returns unit without a returned operand"),
                ));
            }
            // A callee with no row and no cut is never a negative here: nothing
            // proves it never returns, and a row-less set carries none of the
            // procedure-level incompleteness a row would.
            if callee_rows.is_empty() && callee_rows.cut.is_none() {
                // The unit frontier says more when the callee does return.
                if callee_rows.unit_returns == 0 {
                    target_open.push((
                        GuardedPathOpenKind::CalleeNotEntered,
                        format!("{name} yields no return rows"),
                    ));
                }
                target_open.extend(callee_rows.procedure_open.iter().cloned());
            }
            for (index, callee_row) in callee_rows.rows().iter().enumerate() {
                let piece = [ordinal as u32, index as u32];
                // A callee row that ends at one of the callee's formals goes on
                // through the actual of this call, traced in this frame.
                let Some(port) = formal_port(callee_row) else {
                    if !self.admit(report, procedure, out, || {
                        compose(draft, callee_row, None, target, &call_site, &piece, &extra)
                    }) {
                        return None;
                    }
                    continue;
                };
                // A transfer only partly proven (an argument conversion that may
                // run user code) does not make the formal the written actual: the
                // row stops open at the binding.
                if let Some(partial) = &target.partial {
                    if !self.admit(report, procedure, out, || {
                        composed_open(
                            draft,
                            callee_row,
                            target,
                            &call_site,
                            &piece,
                            GuardedPathOpenKind::ExitOperandOpen,
                            format!("the transfer into {name} is partial: {partial}"),
                            &extra,
                        )
                    }) {
                        return None;
                    }
                    continue;
                }
                let position = match actual_position(call_row, &target.procedure, &port) {
                    Ok(position) => position,
                    Err(reason) => {
                        if !self.admit(report, procedure, out, || {
                            composed_open(
                                draft,
                                callee_row,
                                target,
                                &call_site,
                                &piece,
                                GuardedPathOpenKind::ExitOperandOpen,
                                reason,
                                &extra,
                            )
                        }) {
                            return None;
                        }
                        continue;
                    }
                };
                let Some(actuals) =
                    self.actual_rows(report, procedure, call, position, remaining, chain)
                else {
                    if !self.admit(report, procedure, out, || {
                        composed_open(
                            draft,
                            callee_row,
                            target,
                            &call_site,
                            &piece,
                            GuardedPathOpenKind::ExitOperandOpen,
                            "recurrence: the actual of this call is already being traced"
                                .to_owned(),
                            &extra,
                        )
                    }) {
                        return None;
                    }
                    continue;
                };
                let actuals = Owned::new(self, actuals);
                if self.interrupted(report) {
                    return None;
                }
                if let Some(cut) = actuals.cut {
                    out.cut = out.cut.or(Some(cut));
                }
                let actuals_complete = actuals.cut.is_none()
                    && actuals.procedure_open.is_empty()
                    && actuals.rows().iter().all(|row| row.row.complete);
                let mut actual_reasons_added = false;
                if actuals.is_empty() {
                    let (kind, reason) = match actuals.cut {
                        Some(cut) => cut.open(),
                        None => (
                            GuardedPathOpenKind::ExitOperandOpen,
                            "the actual of this call has no traced row".to_owned(),
                        ),
                    };
                    if !self.admit(report, procedure, out, || {
                        composed_open(
                            draft, callee_row, target, &call_site, &piece, kind, reason, &extra,
                        )
                    }) {
                        return None;
                    }
                    continue;
                }
                for (found, actual) in actuals.rows().iter().enumerate() {
                    let mut extra = extra.clone();
                    if let Some(cut) = actuals.cut {
                        extra.push(cut.open());
                    }
                    match pairing(draft, actual) {
                        // A contradiction is a sound negative only when the callee's
                        // set, the actual's set and the dispatch are all the routes
                        // there are. Otherwise the caller route stays open with what
                        // the sets leave open.
                        Pairing::Contradicts if callee_complete && actuals_complete => {
                            assert!(
                                actual.cut_cap.is_none(),
                                "a row cut at its transfer cap is open, so never dropped"
                            );
                            contradicted = true;
                            continue;
                        }
                        Pairing::Contradicts => {
                            if !callee_complete && !callee_reasons_added {
                                callee_reasons_added = true;
                                if let Some(cut) = callee_rows.cut {
                                    let (kind, detail) = cut.open();
                                    reasons.add(kind, &detail);
                                }
                                reasons.add_all(
                                    callee_rows
                                        .procedure_open
                                        .iter()
                                        .map(|(kind, detail)| (*kind, detail.as_str())),
                                );
                                for row in callee_rows.rows().iter().filter(|row| !row.row.complete)
                                {
                                    reasons.absorb_row(row);
                                }
                            }
                            if !actuals_complete && !actual_reasons_added {
                                actual_reasons_added = true;
                                if let Some(cut) = actuals.cut {
                                    let (kind, detail) = cut.open();
                                    reasons.add(kind, &detail);
                                }
                                reasons.add_all(
                                    actuals
                                        .procedure_open
                                        .iter()
                                        .map(|(kind, detail)| (*kind, detail.as_str())),
                                );
                                for row in actuals.rows().iter().filter(|row| !row.row.complete) {
                                    reasons.absorb_row(row);
                                }
                            }
                            reasons.add(
                                GuardedPathOpenKind::SemanticGap,
                                &format!(
                                    "every known route through {name} contradicts the caller route, but the route sets are not proven complete"
                                ),
                            );
                            continue;
                        }
                        Pairing::Unproven(reason) => {
                            extra.push((GuardedPathOpenKind::SemanticGap, reason))
                        }
                        Pairing::Fits => {}
                    }
                    let piece = [ordinal as u32, index as u32, found as u32];
                    if !self.admit(report, procedure, out, || {
                        compose(
                            draft,
                            callee_row,
                            Some(actual),
                            target,
                            &call_site,
                            &piece,
                            &extra,
                        )
                    }) {
                        return None;
                    }
                }
            }
            let (route_reasons, omitted, route_cap) = reasons.finish();
            self.report_omitted_reasons(report, procedure, omitted);
            unit_opens.extend(route_reasons);
            // The draft itself is the last row only for the last target.
            let last = ordinal + 1 == targets;
            if out.len() == before {
                // Every pairing of this target was a contradiction: this route has
                // no origin through it. Anything else unproven keeps the row open.
                target_open.extend(unit_opens);
                if contradicted && target_open.is_empty() {
                    continue;
                }
                if last {
                    return Some(LastRow::target(target_open, ordinal, multi, route_cap));
                }
                if !self.admit(report, procedure, out, || {
                    distinct_target(
                        with_opens(draft.clone(), &target_open),
                        ordinal,
                        multi,
                        route_cap,
                    )
                }) {
                    return None;
                }
            } else if !unit_opens.is_empty() {
                let opens: Vec<_> = resolved.opens.iter().cloned().chain(unit_opens).collect();
                if last {
                    return Some(LastRow::target(opens, ordinal, multi, route_cap));
                }
                if !self.admit(report, procedure, out, || {
                    distinct_target(with_opens(draft.clone(), &opens), ordinal, multi, route_cap)
                }) {
                    return None;
                }
            }
        }
        None
    }

    /// Keep the draft itself, open for `last`'s reasons. The frontiers it gains
    /// are paid for in one required charge. When that is refused the row is
    /// kept anyway with only the cut frontier its reserve covers, and the set
    /// is cut: a row is never lost to a refusal.
    fn keep_open(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        out: &mut RowSet,
        draft: TransferDraft,
        last: LastRow,
    ) {
        let file_len = draft.row.procedure.file.len();
        let growth: usize = last
            .opens
            .iter()
            .map(|(_, detail)| super::summary::frontier_bytes(detail.len(), Some(file_len)))
            .sum();
        let shape = |row| distinct_target(row, last.ordinal, last.multi, last.cut_cap);
        if self.engine.charge(growth) {
            let mut row = shape(with_opens(draft, &last.opens));
            row.charged += growth;
            out.keep(row);
        } else {
            self.exhausted.set(Some(Cut::Retention));
            out.cut = out.cut.or(Some(Cut::Retention));
            self.report_cut(report, Cut::Retention, procedure);
            out.keep(shape(attach_cut(draft, Cut::Retention)));
        }
    }

    /// An input row of `procedure` replaced by what its proven callers pass: one
    /// row per exact caller site and traced actual, to the depth. The caller
    /// discovery's own gaps (capped, ambiguous, a public item or a trait
    /// implementation that outside callers can reach) are on every row; what one
    /// caller's actual or binding cannot prove is that caller's own open row. With
    /// no caller found the entry value stays, closed only when the discovery was
    /// complete.
    fn enter_callers(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        draft: TransferDraft,
        formal: Option<u32>,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        let mut out = RowSet::default();
        match self.callers_rows(
            report, procedure, &draft, formal, remaining, chain, &mut out,
        ) {
            Some(opens) => self.keep_entry(report, procedure, &mut out, draft, &opens),
            None => self.engine.account.release(draft.charged),
        }
        out
    }

    /// Admit the rows the callers give for the input `draft` into `out`. `Some`
    /// says no caller row replaces the draft: it stays the entry value, with
    /// these reasons it is open.
    #[allow(clippy::too_many_arguments)]
    fn callers_rows(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        draft: &TransferDraft,
        formal: Option<u32>,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
        out: &mut RowSet,
    ) -> Option<Vec<(GuardedPathOpenKind, String)>> {
        let path = rel_path_string(procedure.file());
        let plan = {
            let mut guard = self.engine.account.semantic.borrow_mut();
            let semantic: &mut SemanticQueryContext<'_> = &mut guard;
            let mut budget = self.budget.borrow_mut();
            plan_incoming(
                self.ambient.analyzer,
                self.ambient.token,
                semantic,
                &mut budget,
                self.ambient.limits,
                self.ambient.cancel,
                report,
                procedure,
                1,
                &path,
            )
        };
        if self.interrupted(report) {
            return None;
        }
        // Callers outside the workspace are not enumerated, so a procedure they
        // can call is never reported complete.
        let external = self.externally_callable(procedure);
        if let Some(reason) = &external {
            report.typed(
                CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
                Incompleteness::Content,
                brokk_bifrost_core::bounded_prose!("value-transfers: IncompleteCallers: {reason}"),
            );
        }
        // Each chain already includes the seed gaps. Cap its entire discovery
        // once, including any recursive edge and external callers. Only an
        // unexpanded entry needs the seed gaps on their own.
        let discovery = |report: &mut Report<'_>, opens: &[(GuardedPathOpenKind, String)]| {
            let mut reasons = Reasons::default();
            reasons.add_all(opens.iter().map(|(kind, detail)| (*kind, detail.as_str())));
            if let Some(reason) = &external {
                reasons.add(GuardedPathOpenKind::IncompleteCallers, reason);
            }
            let (kept, omitted, _) = reasons.finish();
            self.report_omitted_reasons(report, procedure, omitted);
            kept
        };
        let port = match formal {
            Some(index) => ContractPort::Formal { index },
            None => ContractPort::Receiver,
        };
        // Each caller's edge, with what the discovery found about that chain alone.
        let edges: Vec<(&CallerEdge, &[(GuardedPathOpenKind, String)])> = plan
            .chains
            .iter()
            .filter_map(|found| {
                found
                    .edges
                    .first()
                    .map(|edge| (edge, found.opens.as_slice()))
            })
            .collect();
        // The edges' bindings are held, with the plan that owns them, until the
        // callers' rows are built: working bytes, charged together up front and
        // given back when the plan is dropped, never earlier.
        let mut working = Working::new(self);
        let held: usize = edges
            .iter()
            .map(|(edge, _)| bindings_bytes(&edge.bindings))
            .sum();
        if !edges.is_empty() && (refuse_binding_charge() || !self.engine.charge(held)) {
            self.exhausted.set(Some(Cut::Retention));
            out.cut = out.cut.or(Some(Cut::Retention));
            self.report_cut(report, Cut::Retention, procedure);
            let mut opens = discovery(report, &plan.seed_opens);
            opens.push((
                GuardedPathOpenKind::BudgetExceeded,
                "the bindings of the callers could not be retained".to_owned(),
            ));
            return Some(opens);
        }
        working.hold(held);
        for (ordinal, (edge, chain_opens)) in edges.iter().enumerate() {
            // The discovery's gaps and this chain's own, on this caller's rows only.
            let edge_shared = discovery(report, chain_opens);
            let caller = {
                let mut guard = self.engine.account.semantic.borrow_mut();
                plan.arena.live(&mut guard, procedure, edge.caller)
            };
            let Some(caller) = caller else {
                let reason = (
                    GuardedPathOpenKind::IncompleteCallers,
                    "a caller procedure could not be re-acquired".to_owned(),
                );
                if !self.caller_open(
                    report,
                    procedure,
                    out,
                    draft,
                    ordinal,
                    &edge_shared,
                    &[reason],
                    &FrontierAt::file(&draft.row.procedure.file),
                ) {
                    return None;
                }
                continue;
            };
            // This caller's own reasons are located at its call site.
            let at = call_frontier_at(&caller, edge.site, &draft.row.procedure.file);
            let position = match caller.handle.semantics().call_site(edge.site) {
                Some(call_row) => actual_position(call_row, procedure, &port),
                None => Err("the caller's call site is not in its procedure".to_owned()),
            };
            let position = match position {
                Ok(position) => position,
                Err(reason) => {
                    let reason = (GuardedPathOpenKind::IncompleteCallers, reason);
                    if !self.caller_open(
                        report,
                        procedure,
                        out,
                        draft,
                        ordinal,
                        &edge_shared,
                        &[reason],
                        &at,
                    ) {
                        return None;
                    }
                    continue;
                }
            };
            // A dispatch the provider does not prove is not an edge into the
            // formal; one it only partly proves (an argument conversion that may
            // run user code) does not make the caller's actual the value the
            // formal receives: the binding stops open and the actual is not
            // traced.
            let name = super::interproc::procedure_name(&procedure.handle);
            let proven = {
                let mut guard = self.engine.account.semantic.borrow_mut();
                proven_transfer(&mut guard, &caller, edge.site, procedure)
            };
            let reasons = match proven {
                Err(_) => vec![(
                    GuardedPathOpenKind::IncompleteCallers,
                    format!("dispatch into {name} at this site is not proven"),
                )],
                Ok(ProvenTransfer {
                    partial: Some(partial),
                }) => {
                    let written = draft.row.source.written_operand.clone().unwrap_or_default();
                    vec![
                        (
                            GuardedPathOpenKind::SemanticGap,
                            format!("the transfer into {name} is partial: {partial}"),
                        ),
                        (
                            GuardedPathOpenKind::ExitOperandOpen,
                            format!(
                                "{written}: actual_binding: the transfer into {name} is partial: {partial}"
                            ),
                        ),
                    ]
                }
                Ok(ProvenTransfer { partial: None }) => Vec::new(),
            };
            if !reasons.is_empty() {
                if !self.caller_open(
                    report,
                    procedure,
                    out,
                    draft,
                    ordinal,
                    &edge_shared,
                    &reasons,
                    &at,
                ) {
                    return None;
                }
                continue;
            }
            let key = caller.handle.durable_key();
            if chain.contains(&key) {
                let reason = (
                    GuardedPathOpenKind::RecursionCycle,
                    "a caller is already on the call chain; its callers are not expanded"
                        .to_owned(),
                );
                if !self.caller_open(
                    report,
                    procedure,
                    out,
                    draft,
                    ordinal,
                    &edge_shared,
                    &[reason],
                    &at,
                ) {
                    return None;
                }
                continue;
            }
            chain.push(key);
            let ok = self.compose_caller(
                report,
                procedure,
                out,
                draft,
                &caller,
                edge,
                ordinal,
                position,
                &edge_shared,
                remaining,
                chain,
            );
            chain.pop();
            if !ok {
                return None;
            }
        }
        // No caller row: the entry value stays.
        out.is_empty().then(|| discovery(report, &plan.seed_opens))
    }

    /// The rows one caller edge gives. `false` ends the walk (a cap, a refusal
    /// or an interruption).
    #[allow(clippy::too_many_arguments)]
    fn compose_caller(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        out: &mut RowSet,
        draft: &TransferDraft,
        caller: &SemanticProcedureValue,
        edge: &CallerEdge,
        ordinal: usize,
        position: Option<u32>,
        shared: &[(GuardedPathOpenKind, String)],
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> bool {
        let at = call_frontier_at(caller, edge.site, &draft.row.procedure.file);
        // The caller's own argument row for the one actual: the call is pinned. The
        // actual is evaluated in the caller's frame before the callee is entered,
        // so its outgoing chain is the caller alone, not the incoming ancestry;
        // the incoming chain (`chain`) still catches incoming recursion, and the
        // depth, the active actuals and the nested-summary bound end the rest.
        let mut outgoing = vec![caller.handle.durable_key()];
        let actuals = Owned::new(
            self,
            self.rows_of(
                report,
                caller,
                ValueTransferPort::Argument,
                remaining - 1,
                Some(Selected::Actual((edge.site, position))),
                &mut outgoing,
            ),
        );
        if self.interrupted(report) {
            return false;
        }
        let mut edge_extra: Vec<(GuardedPathOpenKind, String)> = shared.to_vec();
        if let Some(cut) = actuals.cut {
            out.cut = out.cut.or(Some(cut));
            edge_extra.push(cut.open());
        }
        if actuals.is_empty() {
            let reason = match actuals.cut {
                Some(cut) => cut.open(),
                None => (
                    GuardedPathOpenKind::IncompleteCallers,
                    "the actual of a caller has no traced row".to_owned(),
                ),
            };
            return self.caller_open(
                report,
                procedure,
                out,
                draft,
                ordinal,
                shared,
                &[reason],
                &at,
            );
        }
        for (found, actual) in actuals.rows().iter().enumerate() {
            let Some(call_site) = actual.row.selected_port.callee.clone() else {
                let reason = (
                    GuardedPathOpenKind::IncompleteCallers,
                    "the caller's call has no reported site".to_owned(),
                );
                if !self.caller_open(
                    report,
                    procedure,
                    out,
                    draft,
                    ordinal,
                    shared,
                    &[reason],
                    &at,
                ) {
                    return false;
                }
                continue;
            };
            // The actual is the caller's own formal and the caller is called in
            // turn: its callers supply the value. At the depth limit the formal
            // is a closed depth boundary.
            let continued = formal_port(actual);
            let through = Owned::new(
                self,
                // Only the formal the actual came from is built and expanded.
                match (&continued, remaining > 1) {
                    (Some(port), true) => match port {
                        ContractPort::Formal { index } => self.rows_of(
                            report,
                            caller,
                            ValueTransferPort::Input,
                            remaining - 1,
                            Some(Selected::Input(Some(*index))),
                            chain,
                        ),
                        ContractPort::Receiver => self.rows_of(
                            report,
                            caller,
                            ValueTransferPort::Input,
                            remaining - 1,
                            Some(Selected::Input(None)),
                            chain,
                        ),
                        ContractPort::Opaque { .. } => RowSet::default(),
                    },
                    _ => RowSet::default(),
                },
            );
            if self.interrupted(report) {
                return false;
            }
            let mut extra = edge_extra.clone();
            if let Some(cut) = through.cut {
                out.cut = out.cut.or(Some(cut));
                extra.push(cut.open());
            }
            let matching: Vec<&TransferDraft> = through
                .rows()
                .iter()
                .filter(|row| input_port(row).is_some() && input_port(row) == continued)
                .collect();
            let boundary = matching.is_empty() && continued.is_some() && remaining <= 1;
            // The caller is called in turn, yet it gave no input row for its own
            // formal: the origin is the formal, not a proven value.
            if matching.is_empty() && continued.is_some() && remaining > 1 && through.cut.is_none()
            {
                extra.push((
                    GuardedPathOpenKind::IncompleteCallers,
                    "the caller's formal has no input row to continue it".to_owned(),
                ));
            }
            let inputs: Vec<Option<&TransferDraft>> = if matching.is_empty() {
                vec![None]
            } else {
                matching.into_iter().map(Some).collect()
            };
            for (index, input) in inputs.into_iter().enumerate() {
                let piece = [ordinal as u32, found as u32, index as u32];
                if !self.admit(report, procedure, out, || {
                    compose_incoming(
                        draft, actual, input, edge, &call_site, &extra, &piece, boundary,
                    )
                }) {
                    return false;
                }
            }
        }
        true
    }

    /// One caller's own open row: the entry value stays the origin, open for the
    /// discovery's reasons and this caller's own, and distinct from every other
    /// caller's. `false` when admitting it was refused.
    #[allow(clippy::too_many_arguments)]
    fn caller_open(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        out: &mut RowSet,
        draft: &TransferDraft,
        ordinal: usize,
        shared: &[(GuardedPathOpenKind, String)],
        reasons: &[(GuardedPathOpenKind, String)],
        at: &FrontierAt,
    ) -> bool {
        self.admit(report, procedure, out, || {
            distinct_target(
                entry_open_at(draft.clone(), shared, reasons, at),
                ordinal,
                true,
                None,
            )
        })
    }

    /// Keep the input draft itself as the entry value: closed when the discovery
    /// found no caller and left nothing open, else open for `opens`. The
    /// frontiers it gains are paid for in one required charge; a refusal keeps the
    /// row with the cut frontier its reserve covers.
    fn keep_entry(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        out: &mut RowSet,
        draft: TransferDraft,
        opens: &[(GuardedPathOpenKind, String)],
    ) {
        let file_len = draft.row.procedure.file.len();
        let growth: usize = opens
            .iter()
            .map(|(_, detail)| super::summary::frontier_bytes(detail.len(), Some(file_len)))
            .sum();
        if self.engine.charge(growth) {
            let mut row = entry_open(draft, opens);
            row.charged += growth;
            out.keep(row);
        } else {
            self.exhausted.set(Some(Cut::Retention));
            out.cut = out.cut.or(Some(Cut::Retention));
            self.report_cut(report, Cut::Retention, procedure);
            out.keep(attach_cut(draft, Cut::Retention));
        }
    }

    /// Why callers outside the workspace may call `procedure`: a public item,
    /// a trait implementation, or a body whose syntax could not be read.
    fn externally_callable(&self, procedure: &SemanticProcedureValue) -> Option<String> {
        let syntax = match super::super::language_rules::selected_syntax(
            self.ambient.analyzer,
            procedure.file(),
            procedure.source_text(),
        ) {
            Ok(syntax) => syntax,
            Err(_) => {
                return Some(
                    "the procedure's syntax is unavailable, so its visibility is unknown"
                        .to_owned(),
                );
            }
        };
        let span = procedure.byte_span();
        let unknown = || {
            Some(
                "the procedure's declaration is not found in its syntax, so its visibility is unknown"
                    .to_owned(),
            )
        };
        let Some(mut node) = syntax
            .tree()
            .root_node()
            .descendant_for_byte_range(span.start, span.end)
        else {
            return unknown();
        };
        while node.kind() != "function_item" {
            let Some(parent) = node.parent() else {
                return unknown();
            };
            node = parent;
        }
        if brokk_bifrost_rust::imports::rust_item_visibility(node, procedure.source_text())
            == brokk_bifrost_core::analyzer::rust_facts::RustVisibility::Public
        {
            return Some(
                "the procedure is public: callers outside the workspace are not enumerated"
                    .to_owned(),
            );
        }
        if brokk_bifrost_rust::declarations::rust_fn_may_have_non_source_callers(
            node,
            procedure.source_text(),
        ) {
            return Some(
                "the procedure may be called by the runtime, the linker or a macro (an extern ABI, an attribute outside the inert set, or the entry point): callers outside the source are not enumerated"
                    .to_owned(),
            );
        }
        let body = brokk_bifrost_rust::syntax::parent_outside_attributes(node)?;
        let owner = body.parent()?;
        if owner.kind() != "impl_item" || owner.child_by_field_name("body") != Some(body) {
            return None;
        }
        owner.child_by_field_name("trait").map(|_| {
            "the procedure implements a trait: callers through the trait outside the workspace are not enumerated"
                .to_owned()
        })
    }

    /// The one budget stop for reasons a row did not list: how many were left out.
    fn report_omitted_reasons(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        omitted: usize,
    ) {
        if omitted > 0 {
            let cap = reason_cap();
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "value-transfers kept the first {cap} reasons a route stays open and left {omitted} more out"
                ),
                exhausted_root(
                    rel_path_string(procedure.file()),
                    procedure.wire_id(),
                    "guarded_paths/contradiction_reasons",
                    cap,
                    cap,
                ),
            );
        }
    }

    /// The rows of the one actual of `call` at `position`, traced in the
    /// caller's own frame at `remaining`. `None` when that actual is already
    /// being traced further out; past the bound of actuals traced inside one
    /// another the set is empty and cut.
    fn actual_rows(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        call: CallSiteId,
        position: Option<u32>,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> Option<RowSet> {
        let key = procedure.handle.durable_key();
        let selector = (call, position);
        if self
            .active
            .borrow()
            .iter()
            .any(|(held, active)| *held == key && *active == selector)
        {
            return None;
        }
        // Checked before descending: depth bounds callee entry, and this bounds
        // the actuals traced inside one another at one depth.
        if self.active.borrow().len() >= MAX_ACTIVE_ACTUALS {
            self.report_cut(report, Cut::ActualBound, procedure);
            return Some(RowSet::cut(Cut::ActualBound));
        }
        self.active.borrow_mut().push((key, selector));
        let rows = self.rows_of(
            report,
            procedure,
            ValueTransferPort::Argument,
            remaining,
            Some(Selected::Actual(selector)),
            chain,
        );
        self.active.borrow_mut().pop();
        Some(rows)
    }

    /// Charge and keep one composed row. A refusal by the allowance or the
    /// resident budget cuts the set and ends the composition.
    fn admit(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        out: &mut RowSet,
        build: impl FnOnce() -> TransferDraft,
    ) -> bool {
        let mut row = build();
        let bytes = held_bytes(&row.row);
        let mut refusal = None;
        if !refused_past_cap(
            self.composed.get(),
            self.allowance,
            Cut::Allowance,
            &mut refusal,
        ) && !self.engine.charge(bytes)
        {
            refusal = Some(Cut::Retention);
        }
        if let Some(cut) = refusal {
            self.exhausted.set(Some(cut));
            out.cut = out.cut.or(Some(cut));
            self.report_cut(report, cut, procedure);
            return false;
        }
        self.composed.set(self.composed.get() + 1);
        row.charged = bytes;
        out.keep(row);
        true
    }

    /// The rows of `procedure`'s port at `depth` (cut to one actual when
    /// `select` names it), with its own calls entered. The set is computed when
    /// it is needed and has one owner; each nested summary counts against
    /// `MAX_NESTED_SUMMARIES`.
    fn rows_of(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        port: ValueTransferPort,
        depth: u8,
        select: Option<Selected>,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        if self.ambient.cancel.is_cancelled() {
            report.cancel();
            return RowSet::default();
        }
        let mut refused = None;
        if refused_past_cap(
            self.summaries.get(),
            nested_summary_cap(),
            Cut::Summaries,
            &mut refused,
        ) {
            self.exhausted.set(Some(Cut::Summaries));
            self.report_cut(report, Cut::Summaries, procedure);
            return RowSet::cut(Cut::Summaries);
        }
        self.summaries.set(self.summaries.get() + 1);
        let collected = {
            let mut guard = self.engine.account.semantic.borrow_mut();
            let semantic: &mut SemanticQueryContext<'_> = &mut guard;
            callee_drafts(
                self.ambient,
                semantic,
                &mut *report.diagnostics,
                &mut *report.sink,
                procedure,
                port,
                depth,
                self.allowance,
                select,
            )
        };
        if let Some(cut) = collected.cut {
            self.report_collected_cut(report, cut, procedure);
        }
        let mut collected = collected;
        let (cut, unit_returns, procedure_open) = (
            collected.cut,
            collected.unit_returns,
            std::mem::take(&mut collected.procedure_open),
        );
        // The nested summary released what it charged for the rows it built: the
        // walk holds them under one required charge of its own for its lifetime,
        // and a refusal drops the rows and cuts the set. Every row after this
        // is charged, so none is charged twice.
        let mut set = if !collected.charge_uncharged(|bytes| self.engine.charge(bytes)) {
            self.exhausted.set(Some(Cut::Retention));
            self.report_cut(report, Cut::Retention, procedure);
            RowSet::cut(Cut::Retention)
        } else if depth > 0 {
            self.expand(report, procedure, collected.into_rows(), depth, chain)
        } else {
            collected
        };
        set.cut = cut.or(set.cut);
        set.unit_returns = unit_returns;
        set.procedure_open = procedure_open;
        set
    }
}

/// How a caller row's route and an actual's route fit one execution.
enum Pairing {
    Fits,
    /// A branch that runs once in the frame is taken one way on one route and
    /// the other way on the other: no execution has both.
    Contradicts,
    Unproven(String),
}

fn pairing(caller: &TransferDraft, actual: &TransferDraft) -> Pairing {
    #[cfg(test)]
    if FORCE_CONTRADICTION.with(Cell::get) {
        return Pairing::Contradicts;
    }
    let (caller, actual) = (caller, actual);
    let folded = |row: &CodeQueryValueTransfer| {
        !row.alternatives.is_empty() || !row.collapsed_branches.is_empty()
    };
    if folded(&caller.row) || folded(&actual.row) {
        return Pairing::Unproven(
            "route_fold_across_calls: a decision folded in the caller row or the actual's row is not paired guard by guard"
                .to_owned(),
        );
    }
    // Each guard site, by where it is and what it tests, with the polarities
    // the route takes there.
    // Only the guards of the frame both rows are in: a guard an entered callee
    // contributed belongs to that invocation, not to this frame.
    let polarities = |draft: &TransferDraft| {
        let mut sites: HashMap<String, (bool, bool)> = HashMap::default();
        for (guard, frame) in draft.row.guards.iter().zip(&draft.guard_frames) {
            let Some(polarity) = guard.polarity.filter(|_| *frame == 0) else {
                continue;
            };
            if !is_binary_guard(guard.kind) {
                continue;
            }
            let entry = sites
                .entry(format!(
                    "{:?}|{:?}|{:?}",
                    guard.file, guard.range, guard.kind
                ))
                .or_default();
            if polarity {
                entry.0 = true;
            } else {
                entry.1 = true;
            }
        }
        sites
    };
    // The frame-0 guards that are not two-way, each as what identifies it: two
    // rows that select the same arms, and no others, are on routes of one
    // execution as far as these guards say.
    let (held, taken) = (polarities(caller), polarities(actual));
    let (mut contradiction, mut both) = (false, false);
    for (site, (held_true, held_false)) in &held {
        let Some((taken_true, taken_false)) = taken.get(site) else {
            continue;
        };
        if (*held_true && *held_false) || (*taken_true && *taken_false) {
            both = true;
        } else if (*held_true && *taken_false) || (*held_false && *taken_true) {
            contradiction = true;
        }
    }
    // A site in a loop can run again with the other polarity.
    if both || (contradiction && (!caller.row.loops.is_empty() || !actual.row.loops.is_empty())) {
        return Pairing::Unproven(
            "guard_polarity_across_iterations: a guard is taken both ways across the routes and its polarity across iterations is unproven"
                .to_owned(),
        );
    }
    if contradiction {
        return Pairing::Contradicts;
    }
    // An N-way selection is not a polarity at a site: two rows that each select
    // arms, and not the same ones, are not shown to be on one execution.
    let (caller_arms, actual_arms) = (
        arm_selections(&caller.row.guards, &caller.guard_frames),
        arm_selections(&actual.row.guards, &actual.guard_frames),
    );
    if !caller_arms.is_empty() && !actual_arms.is_empty() && caller_arms != actual_arms {
        return Pairing::Unproven(
            "match_arm_pairing: arm selection across the caller and actual routes is not paired"
                .to_owned(),
        );
    }
    Pairing::Fits
}

/// Whether a guard is a two-way decision whose polarity at its site describes
/// the route: `Condition` (an if/while/boolean test) and `PatternTestOpaque`
/// (a pattern test taken or not). `SwitchCase`, `SwitchFallthrough` and
/// `MatchArmSelected` pick among many, so a polarity at one site says nothing
/// about another arm. No wildcard: a new kind must be classified here.
pub(super) fn is_binary_guard(kind: GuardedPathGuardKind) -> bool {
    match kind {
        GuardedPathGuardKind::Condition | GuardedPathGuardKind::PatternTestOpaque => true,
        GuardedPathGuardKind::SwitchCase
        | GuardedPathGuardKind::SwitchFallthrough
        | GuardedPathGuardKind::MatchArmSelected => false,
    }
}

/// The frame-0 guards that are not two-way decisions, each as what identifies
/// it, sorted and deduplicated: two routes that select the same arms, and no
/// others, are on routes of one execution as far as these guards say. Shared
/// by the upstream and downstream route pairings.
pub(super) fn arm_selections(guards: &[GuardedPathGuard], guard_frames: &[u32]) -> Vec<String> {
    let mut selected: Vec<String> = guards
        .iter()
        .zip(guard_frames)
        .filter(|(guard, frame)| **frame == 0 && !is_binary_guard(guard.kind))
        .map(|(guard, _)| {
            format!(
                "{:?}|{:?}|{:?}|{:?}|{:?}",
                guard.file, guard.range, guard.kind, guard.polarity, guard.prior_arms_unselected
            )
        })
        .collect();
    selected.sort_unstable();
    selected.dedup();
    selected
}

pub(super) fn is_rust(procedure: &SemanticProcedureValue) -> bool {
    crate::analyzer::common::language_for_file(procedure.file()).config_label() == "rust"
}

pub(super) fn callee_reference(procedure: &SemanticProcedureValue) -> GuardedPathProcedureRef {
    GuardedPathProcedureRef {
        file: rel_path_string(procedure.file()),
        name: super::interproc::procedure_name(&procedure.handle).to_owned(),
        range: Some(procedure.public().range),
        declaration_id: None,
        procedure_id: Some(procedure.wire_id()),
    }
}

/// The formal or receiver a callee row ends at, when it does.
fn formal_port(row: &TransferDraft) -> Option<ContractPort> {
    let source = &row.row.source;
    match source.kind {
        ValueTransferEndpointKind::EntryValue | ValueTransferEndpointKind::InputField => {
            source.place.as_ref().map(|place| place.port.clone())
        }
        _ => None,
    }
}

/// The frontier of a composed row that does not merge a decision or a loop of
/// another invocation.
const ROUTE_FOLD_GAP: &str = "route_fold_across_calls: a decision folded in a callee or actual row is not merged with the caller's guards";

/// The most distinct reasons one open row lists for contradicted routes.
const MAX_REASONS: usize = 16;

fn reason_cap() -> usize {
    #[cfg(test)]
    let cap = REASON_CAP.get();
    #[cfg(not(test))]
    let cap = MAX_REASONS;
    cap
}

/// Distinct reasons a route stays open, kept as they are found: a reason seen
/// before is not cloned again, and past the cap they are only counted.
#[derive(Default)]
pub(super) struct Reasons {
    kept: Vec<(GuardedPathOpenKind, String)>,
    seen: HashMap<u8, HashSet<String>>,
    /// The distinct reasons past the cap, by hash: counted, never cloned.
    omitted: HashSet<u64>,
    /// The largest transfer cap that cut a row whose reasons were absorbed, so
    /// the open row that stands for them reports the same cap.
    cut_cap: Option<usize>,
}

impl Reasons {
    pub(super) fn add(&mut self, kind: GuardedPathOpenKind, detail: &str) {
        if self
            .seen
            .get(&(kind as u8))
            .is_some_and(|details| details.contains(detail))
        {
            return;
        }
        if self.kept.len() >= reason_cap() {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            (kind as u8, detail).hash(&mut hasher);
            self.omitted.insert(hasher.finish());
            return;
        }
        self.seen
            .entry(kind as u8)
            .or_default()
            .insert(detail.to_owned());
        self.kept.push((kind, detail.to_owned()));
    }

    /// Absorb a discarded row's frontiers and the cap that cut its chain.
    fn absorb_row(&mut self, row: &TransferDraft) {
        self.cut_cap = self.cut_cap.max(row.cut_cap);
        self.add_all(row.row.open.iter().map(|o| (o.kind, o.detail.as_str())));
    }

    fn add_all(&mut self, opens: impl IntoIterator<Item = (GuardedPathOpenKind, impl AsRef<str>)>) {
        for (kind, detail) in opens {
            self.add(kind, detail.as_ref());
        }
    }

    /// The reasons, and the one budget entry that says how many were left out.
    pub(super) fn finish(self) -> (Vec<(GuardedPathOpenKind, String)>, usize, Option<usize>) {
        let mut kept = self.kept;
        let omitted = self.omitted.len();
        if omitted > 0 {
            kept.push((
                GuardedPathOpenKind::BudgetExceeded,
                format!("{omitted} more reasons omitted"),
            ));
        }
        (kept, omitted, self.cut_cap)
    }
}

/// The working bytes of the entered targets' bindings, each given back when its
/// target is done, and all of them when the call ends, whichever way it ends.
struct Working<'x, 'w, 'a, 's, 'q> {
    walk: &'x Walk<'w, 'a, 's, 'q>,
    held: Vec<usize>,
}

impl<'x, 'w, 'a, 's, 'q> Working<'x, 'w, 'a, 's, 'q> {
    fn new(walk: &'x Walk<'w, 'a, 's, 'q>) -> Self {
        Self {
            walk,
            held: Vec::new(),
        }
    }

    fn hold(&mut self, bytes: usize) {
        self.held.push(bytes);
    }

    /// Give back the bytes of every target before the one at `ordinal`.
    fn release_before(&mut self, ordinal: usize) {
        for bytes in self.held.iter_mut().take(ordinal) {
            let bytes = std::mem::take(bytes);
            if bytes > 0 {
                #[cfg(test)]
                if ENTER_TARGET_TWICE.get() {
                    BINDING_EVENTS.with_borrow_mut(|events| events.push("refund"));
                }
                self.walk.engine.account.release(bytes);
            }
        }
    }
}

impl Drop for Working<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        let bytes: usize = self.held.iter().sum();
        if bytes > 0 {
            self.walk.engine.account.release(bytes);
        }
    }
}

/// The draft itself as the last row a call gives, and the reasons it is open.
struct LastRow {
    opens: Vec<(GuardedPathOpenKind, String)>,
    ordinal: usize,
    multi: bool,
    /// The transfer cap that cut a row these reasons were taken from.
    cut_cap: Option<usize>,
}

impl LastRow {
    fn plain(opens: Vec<(GuardedPathOpenKind, String)>) -> Self {
        Self::target(opens, 0, false, None)
    }

    fn target(
        opens: Vec<(GuardedPathOpenKind, String)>,
        ordinal: usize,
        multi: bool,
        cut_cap: Option<usize>,
    ) -> Self {
        Self {
            opens,
            ordinal,
            multi,
            cut_cap,
        }
    }
}

/// A row made from the caller row for one of several entered targets: its own
/// identity, so two targets' open rows are two rows.
fn distinct_target(
    mut row: TransferDraft,
    ordinal: usize,
    multi: bool,
    cut_cap: Option<usize>,
) -> TransferDraft {
    row.cut_cap = row.cut_cap.max(cut_cap);
    if multi {
        let mut digest =
            LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.target_open.v1");
        digest.push(row.row.transfer_id.as_bytes());
        digest.push(&(ordinal as u64).to_le_bytes());
        row.row.transfer_id = digest.finish().to_string();
        row.sort_key.push(ordinal as u32);
    }
    row
}

/// The one owner of a row set the walk built for a call: its rows' charge goes
/// back to the account when it is dropped, whichever way the call ends.
struct Owned<'x, 'w, 'a, 's, 'q> {
    walk: &'x Walk<'w, 'a, 's, 'q>,
    set: RowSet,
}

impl<'x, 'w, 'a, 's, 'q> Owned<'x, 'w, 'a, 's, 'q> {
    fn new(walk: &'x Walk<'w, 'a, 's, 'q>, set: RowSet) -> Self {
        Self { walk, set }
    }
}

impl std::ops::Deref for Owned<'_, '_, '_, '_, '_> {
    type Target = RowSet;

    fn deref(&self) -> &RowSet {
        &self.set
    }
}

impl Drop for Owned<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        let bytes = self.set.charged_bytes();
        if bytes > 0 {
            self.walk.engine.account.release(bytes);
        }
    }
}

/// Say on a charged row that a cut set it came from: the frontier fits in the
/// reserve the row was charged with.
fn attach_cut(row: TransferDraft, cut: Cut) -> TransferDraft {
    let row = with_opens(row, &[cut.open()]);
    assert!(
        row_bytes(&row.row) <= row.charged,
        "a cut frontier outgrew its reserve: {} > {}",
        row_bytes(&row.row),
        row.charged
    );
    row
}

/// Keep `draft` and add the frontiers that say why it was not fully entered.
fn with_opens(mut draft: TransferDraft, opens: &[(GuardedPathOpenKind, String)]) -> TransferDraft {
    assert!(!opens.is_empty(), "a row kept open names why");
    let stop = stop_of(&draft.row, false);
    let sink = stop_of(&draft.row, true);
    for (kind, detail) in opens {
        push_open_at(
            &mut draft.row.open,
            *kind,
            detail.clone(),
            FrontierAt::file(&draft.row.procedure.file),
        );
    }
    reindex(&mut draft.row, stop, sink);
    draft.enter = None;
    draft.callers_of = None;
    draft.row.complete = false;
    draft
}

/// The frontier an endpoint's `open_index` named, before the list changes.
pub(super) fn stop_of(row: &CodeQueryValueTransfer, sink: bool) -> Option<GuardedPathOpenFrontier> {
    let index = if sink {
        row.sink.open_index
    } else {
        row.source.open_index
    }?;
    row.open.get(index as usize).cloned()
}

fn index_in(open: &[GuardedPathOpenFrontier], stop: &GuardedPathOpenFrontier) -> Option<u32> {
    open.iter()
        .position(|frontier| frontier.kind == stop.kind && frontier.detail == stop.detail)
        .map(|index| index as u32)
}

/// Point each endpoint's `open_index` at its frontier again after the list
/// changed, and settle the proof.
fn reindex(
    row: &mut CodeQueryValueTransfer,
    source: Option<GuardedPathOpenFrontier>,
    sink: Option<GuardedPathOpenFrontier>,
) {
    row.source.open_index = source.and_then(|stop| index_in(&row.open, &stop));
    row.sink.open_index = sink.and_then(|stop| index_in(&row.open, &stop));
    row.proof = if row.source.open_index.is_some() || row.sink.open_index.is_some() {
        ValueTransferProof::OpenPrefix
    } else {
        ValueTransferProof::Closed
    };
    row.complete = row.open.is_empty();
}

/// A call on the chain again: the origin is a recurrence, open.
fn recurrence(
    draft: &TransferDraft,
    callee: &SemanticProcedureValue,
    opens: &[(GuardedPathOpenKind, String)],
) -> TransferDraft {
    let mut row = draft.row.clone();
    let sink = stop_of(&row, true);
    if let Some(stop) = stop_of(&row, false) {
        row.open.retain(|open| *open != stop);
    }
    let written = row.source.written_operand.clone().unwrap_or_default();
    let stop = push_open_at(
        &mut row.open,
        GuardedPathOpenKind::ExitOperandOpen,
        format!(
            "{written}: recurrence: the call enters {}, which is already on the call chain",
            super::interproc::procedure_name(&callee.handle)
        ),
        FrontierAt::site_or_file(row.source.site.as_ref(), &row.procedure.file),
    );
    for (kind, detail) in opens {
        push_open_at(
            &mut row.open,
            *kind,
            detail.clone(),
            FrontierAt::file(&row.procedure.file),
        );
    }
    row.source.kind = ValueTransferEndpointKind::Recurrence;
    row.source.depth_boundary = false;
    reindex(&mut row, Some(stop), sink);
    TransferDraft {
        row,
        enter: None,
        charged: 0,
        ..draft.clone()
    }
}

/// A composed row stopped open at the callee's formal, whose actual is not an
/// exact one.
#[allow(clippy::too_many_arguments)]
fn composed_open(
    draft: &TransferDraft,
    callee: &TransferDraft,
    target: &Entered,
    call_site: &GuardedPathSiteRef,
    piece: &[u32],
    kind: GuardedPathOpenKind,
    reason: String,
    extra: &[(GuardedPathOpenKind, String)],
) -> TransferDraft {
    let mut shaped = callee.clone();
    let written = shaped
        .row
        .source
        .written_operand
        .clone()
        .unwrap_or_default();
    shaped.row.source.kind = ValueTransferEndpointKind::Open;
    shaped.row.source.place = None;
    let stop = push_open_at(
        &mut shaped.row.open,
        kind,
        format!("{written}: actual_binding: {reason}"),
        FrontierAt::site_or_file(shaped.row.source.site.as_ref(), &shaped.row.procedure.file),
    );
    let old_stop = stop_of(&shaped.row, false);
    if let Some(old) = old_stop {
        shaped.row.source.open_index = index_in(&shaped.row.open, &old);
    }
    shaped.row.source.open_index = index_in(&shaped.row.open, &stop);
    compose(draft, &shaped, None, target, call_site, piece, extra)
}

/// Compose the caller row `r` (whose origin was the call result) with the callee
/// row `s` that returns through it and, when `s` ends at a formal, the caller's
/// own row `a` for the matching actual.
fn compose(
    r: &TransferDraft,
    s: &TransferDraft,
    a: Option<&TransferDraft>,
    target: &Entered,
    call_site: &GuardedPathSiteRef,
    piece: &[u32],
    extra: &[(GuardedPathOpenKind, String)],
) -> TransferDraft {
    let mut row = r.row.clone();
    let sink_stop = stop_of(&row, true);
    // The call result's stop is replaced by the callee's answer.
    if let Some(stop) = stop_of(&row, false) {
        row.open.retain(|open| *open != stop);
    }
    let origin = a.unwrap_or(s);
    let mut source = origin.row.source.clone();
    let mut source_stop = stop_of(&origin.row, false);
    // A field of the callee's formal read through the caller's own formal
    // extends that place; any other origin cannot be projected exactly.
    if let (Some(a), Some(place)) = (a, s.row.source.place.as_ref())
        && s.row.source.kind == ValueTransferEndpointKind::InputField
        && source_stop.is_none()
    {
        project_field(
            &mut source,
            &mut source_stop,
            &mut row,
            place,
            a.row.source.place.as_ref(),
            "a field of the actual is read in the callee and the actual's origin is not a formal place within the place cap",
        );
    }
    // Every frontier of the callee row and the argument row, and the extras.
    for from in [Some(s), a].into_iter().flatten() {
        for open in &from.row.open {
            push_open_at(
                &mut row.open,
                open.kind,
                open.detail.clone(),
                FrontierAt::of(open),
            );
        }
    }
    for (kind, detail) in extra {
        push_open_at(
            &mut row.open,
            *kind,
            detail.clone(),
            FrontierAt::file(&row.procedure.file),
        );
    }
    // Transfers in execution order: the actual's origin to the actual, into the
    // formal, the callee's own, out of the call, then the caller's.
    let mut transfers = Vec::new();
    if let Some(a) = a {
        transfers.extend(a.row.transfers.iter().cloned());
        transfers.push(ValueTransferStep {
            tag: ValueTransferTag::ActualFormal,
            site: a.row.selected_port.site.clone(),
            path: Vec::new(),
        });
    }
    transfers.extend(s.row.transfers.iter().cloned());
    transfers.push(ValueTransferStep {
        tag: ValueTransferTag::ReturnResult,
        site: Some(call_site.clone()),
        path: Vec::new(),
    });
    transfers.extend(r.row.transfers.iter().cloned());
    let mut cut_cap = r.cut_cap.or(s.cut_cap).or(a.and_then(|a| a.cut_cap));
    row.transfers_truncated = r.row.transfers_truncated
        || s.row.transfers_truncated
        || a.is_some_and(|a| a.row.transfers_truncated);
    if transfers.len() > ROW_TRANSFER_CAP {
        // The kept transfers are the port end of the chain; the origin is cut.
        transfers.drain(..transfers.len() - ROW_TRANSFER_CAP);
        row.transfers_truncated = true;
        cut_cap = Some(ROW_TRANSFER_CAP);
        let first = transfers.first().and_then(|step| step.site.clone());
        source = ValueTransferEndpoint {
            kind: ValueTransferEndpointKind::Open,
            site: first.clone(),
            written_operand: first.and_then(|site| site.snippet),
            place: None,
            callee: None,
            ordinal: None,
            depth_boundary: false,
            open_index: None,
        };
        let stop = push_open_at(
            &mut row.open,
            GuardedPathOpenKind::BudgetExceeded,
            format!(
                "the transfer chain of {} is longer than its transfer cap; the origin is cut",
                row.selected_port.written_operand
            ),
            FrontierAt::file(&row.procedure.file),
        );
        source_stop = Some(stop);
    }
    row.transfers = transfers;
    row.source = source;
    // Route facts: the callee's and the actual's guards join the caller's. A
    // folded decision in either has no shared guard list to index, so it is not
    // merged and the row says so.
    let folded = [Some(s), a]
        .into_iter()
        .flatten()
        .any(|from| !from.row.alternatives.is_empty() || !from.row.collapsed_branches.is_empty());
    // The caller row's guards keep their frames. The callee's frames get indices
    // of their own, and the actual's frame is the caller's; a guard is the same
    // only within a frame, so one site in two invocations is two guards.
    let mut guard_frames = r.guard_frames.clone();
    for (from, own) in [(Some(s), false), (a, true)] {
        let Some(from) = from else { continue };
        let base = guard_frames.iter().copied().max().unwrap_or(0);
        for (guard, frame) in from.row.guards.iter().zip(&from.guard_frames) {
            let frame = if own && *frame == 0 {
                0
            } else {
                base + 1 + frame
            };
            let known = row
                .guards
                .iter()
                .zip(&guard_frames)
                .any(|(held, held_frame)| *held_frame == frame && held == guard);
            if !known {
                row.guards.push(guard.clone());
                guard_frames.push(frame);
            }
        }
    }
    // A loop summary names no file or frame, so a callee's cannot join the
    // caller's without colliding with it: the row keeps its own and says so with
    // the same frontier as a fold. An actual is traced in the caller's own
    // frame, so its loops are the caller's and join the row, once.
    let looped = !s.row.loops.is_empty();
    if let Some(a) = a {
        for summary in &a.row.loops {
            if !row.loops.contains(summary) {
                row.loops.push(summary.clone());
            }
        }
    }
    if folded || looped {
        push_open_at(
            &mut row.open,
            GuardedPathOpenKind::SemanticGap,
            ROUTE_FOLD_GAP.to_owned(),
            FrontierAt::file(&row.procedure.file),
        );
    }
    // The row represents the caller's route and none of the folded decisions of
    // the callee or the actual (it says so above), so it keeps the caller's
    // route count: `row` started as the caller's row.
    if [Some(s), a]
        .into_iter()
        .flatten()
        .any(|from| from.row.feasibility != GuardedPathFeasibility::ConstantProven)
    {
        row.feasibility = GuardedPathFeasibility::RepresentedCfgPath;
    }
    // Frames: this call, the callee's own one level down, then the actual's.
    // The frame is built only here, for a row that is being made.
    let mut frames = vec![GuardedPathCallFrame {
        depth: 1,
        call_site: call_site.clone(),
        callee: callee_reference(&target.procedure),
        bindings: target.bindings.clone(),
        async_mode: GuardedPathAsyncMode::Sync,
    }];
    frames.extend(s.row.call_frames.iter().cloned().map(|mut inner| {
        inner.depth = inner.depth.saturating_add(1);
        inner
    }));
    if let Some(a) = a {
        frames.extend(a.row.call_frames.iter().cloned());
    }
    row.call_frames = frames;
    reindex(&mut row, source_stop, sink_stop);
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.interproc.v1");
    digest.push(r.row.transfer_id.as_bytes());
    digest.push(s.row.transfer_id.as_bytes());
    digest.push(a.map_or("-", |a| a.row.transfer_id.as_str()).as_bytes());
    digest.push(&[r.row.depth_requested]);
    push_frames(&mut digest, &row.call_frames);
    row.transfer_id = digest.finish().to_string();
    let mut sort_key = r.sort_key.clone();
    sort_key.extend_from_slice(piece);
    TransferDraft {
        sort_key,
        row,
        location: r.location.clone(),
        cut_cap,
        enter: None,
        // An argument row composed through a call is still that argument.
        actual_of: r.actual_of,
        callers_of: None,
        route_quiet: r.route_quiet && s.route_quiet && a.is_none_or(|a| a.route_quiet),
        guard_frames,
        charged: 0,
    }
}

/// A field `field` read from a value whose origin is `source`: when the origin
/// is a formal or receiver place (`base`), the origin is that place extended by
/// the field's path, within the place cap; any other origin cannot be projected
/// exactly and stays open, at the site of the origin.
fn project_field(
    source: &mut ValueTransferEndpoint,
    source_stop: &mut Option<GuardedPathOpenFrontier>,
    row: &mut CodeQueryValueTransfer,
    field: &ContractPlace,
    base: Option<&ContractPlace>,
    unproven: &str,
) {
    match base {
        Some(base) if base.path.len() + field.path.len() <= CONTRACT_PLACE_PATH_CAP => {
            let mut path = base.path.clone();
            path.extend(field.path.iter().cloned());
            source.place = Some(ContractPlace {
                port: base.port.clone(),
                path,
            });
            source.kind = ValueTransferEndpointKind::InputField;
        }
        _ => {
            let written = source.written_operand.clone().unwrap_or_default();
            let stop = push_open_at(
                &mut row.open,
                GuardedPathOpenKind::ExitOperandOpen,
                format!("{written}: unmodeled_field_projection: {unproven}"),
                FrontierAt::site_or_file(source.site.as_ref(), &row.procedure.file),
            );
            source.kind = ValueTransferEndpointKind::Open;
            source.place = None;
            *source_stop = Some(stop);
        }
    }
}

/// Where one caller's call is: its own file and range, or the procedure's file
/// when the call has no source mapping.
fn call_frontier_at(
    caller: &SemanticProcedureValue,
    call: CallSiteId,
    procedure_file: &str,
) -> FrontierAt {
    let site = caller.handle.semantics().call_site(call).map(|call_row| {
        let span = super::analysis::mapping_span(caller.handle.semantics(), call_row.source);
        let source = caller.source_text();
        GuardedPathSiteRef {
            file: rel_path_string(caller.file()),
            range: Some(super::super::render::range_for_offsets(
                source,
                &crate::text_utils::compute_line_starts(source),
                span.start,
                span.end,
            )),
            call_site_id: None,
            ast_id: None,
            snippet: None,
        }
    });
    FrontierAt::site_or_file(site.as_ref(), procedure_file)
}

/// The frames a row crosses, as they are part of its identity.
fn push_frames(digest: &mut LengthDelimitedDigest, frames: &[GuardedPathCallFrame]) {
    for frame in frames {
        digest.push(&[frame.depth]);
        digest.push(frame.call_site.file.as_bytes());
        digest.push(format!("{:?}", frame.call_site.range).as_bytes());
        digest.push(
            frame
                .callee
                .procedure_id
                .as_deref()
                .unwrap_or("-")
                .as_bytes(),
        );
    }
}

/// The formal or receiver an input row was made for: the port it selected, which
/// composition keeps, and not its source, which the callers' actual replaces.
fn input_port(row: &TransferDraft) -> Option<ContractPort> {
    row.row
        .selected_port
        .place
        .as_ref()
        .map(|place| place.port.clone())
}

/// The input row as the entry value of its procedure: the "callers are not
/// entered" stop is replaced by `opens`, and with none the entry is closed.
fn entry_open(draft: TransferDraft, opens: &[(GuardedPathOpenKind, String)]) -> TransferDraft {
    let at = FrontierAt::file(&draft.row.procedure.file);
    entry_open_at(draft, opens, &[], &at)
}

/// The same, with `located` reasons at `at` (one caller's call site) after the
/// `opens` that name only the procedure's file.
fn entry_open_at(
    mut draft: TransferDraft,
    opens: &[(GuardedPathOpenKind, String)],
    located: &[(GuardedPathOpenKind, String)],
    at: &FrontierAt,
) -> TransferDraft {
    let sink = stop_of(&draft.row, true);
    if let Some(stop) = stop_of(&draft.row, false) {
        draft.row.open.retain(|open| *open != stop);
    }
    let mut first = None;
    for (kind, detail) in opens {
        let frontier = push_open_at(
            &mut draft.row.open,
            *kind,
            detail.clone(),
            FrontierAt::file(&draft.row.procedure.file),
        );
        first.get_or_insert(frontier);
    }
    for (kind, detail) in located {
        let frontier = push_open_at(&mut draft.row.open, *kind, detail.clone(), at.clone());
        first.get_or_insert(frontier);
    }
    reindex(&mut draft.row, first, sink);
    draft.enter = None;
    draft.callers_of = None;
    draft
}

/// An input row of the callee composed with the caller's row for the actual that
/// feeds it and, when that actual is the caller's own formal, the caller's input
/// row for it: the value runs from the outermost origin through each caller's
/// actual into the formal. The call frame is built here, for a row that is being
/// made.
#[allow(clippy::too_many_arguments)]
fn compose_incoming(
    input: &TransferDraft,
    actual: &TransferDraft,
    through: Option<&TransferDraft>,
    edge: &CallerEdge,
    call_site: &GuardedPathSiteRef,
    extra: &[(GuardedPathOpenKind, String)],
    piece: &[u32],
    boundary: bool,
) -> TransferDraft {
    let mut row = input.row.clone();
    // The "callers are not entered" stop is replaced by what the callers pass.
    if let Some(stop) = stop_of(&row, false) {
        row.open.retain(|open| *open != stop);
    }
    let origin = through.unwrap_or(actual);
    let mut source = origin.row.source.clone();
    let mut source_stop = stop_of(&origin.row, false);
    // A field of the caller's formal, which the callers' own actual replaces: the
    // field path goes on to the origin the callers pass.
    if let (Some(_), Some(field)) = (through, actual.row.source.place.as_ref())
        && actual.row.source.kind == ValueTransferEndpointKind::InputField
        && source_stop.is_none()
        && !actual.route_quiet
    {
        // The formal may have been written, borrowed or called into before the
        // read: its field is not the value the callers passed.
        let unproven = format!("{} may be written before the read", field.display());
        project_field(
            &mut source,
            &mut source_stop,
            &mut row,
            field,
            None,
            &unproven,
        );
    } else if let (Some(through), Some(field)) = (through, actual.row.source.place.as_ref())
        && actual.row.source.kind == ValueTransferEndpointKind::InputField
        && source_stop.is_none()
    {
        project_field(
            &mut source,
            &mut source_stop,
            &mut row,
            field,
            through.row.source.place.as_ref(),
            "a field of the caller's formal is read and the origin the callers pass is not a formal place within the place cap",
        );
    }
    for from in [Some(actual), through].into_iter().flatten() {
        for open in &from.row.open {
            push_open_at(
                &mut row.open,
                open.kind,
                open.detail.clone(),
                FrontierAt::of(open),
            );
        }
    }
    for (kind, detail) in extra {
        push_open_at(
            &mut row.open,
            *kind,
            detail.clone(),
            FrontierAt::file(&row.procedure.file),
        );
    }
    let mut transfers: Vec<ValueTransferStep> = through
        .map(|through| through.row.transfers.clone())
        .unwrap_or_default();
    transfers.extend(actual.row.transfers.iter().cloned());
    transfers.push(ValueTransferStep {
        tag: ValueTransferTag::ActualFormal,
        site: actual.row.selected_port.site.clone(),
        path: Vec::new(),
    });
    let mut cut_cap = actual.cut_cap.or(through.and_then(|t| t.cut_cap));
    row.transfers_truncated =
        actual.row.transfers_truncated || through.is_some_and(|t| t.row.transfers_truncated);
    if transfers.len() > ROW_TRANSFER_CAP {
        transfers.drain(..transfers.len() - ROW_TRANSFER_CAP);
        row.transfers_truncated = true;
        cut_cap = Some(ROW_TRANSFER_CAP);
        let first = transfers.first().and_then(|step| step.site.clone());
        source = ValueTransferEndpoint {
            kind: ValueTransferEndpointKind::Open,
            site: first.clone(),
            written_operand: first.and_then(|site| site.snippet),
            place: None,
            callee: None,
            ordinal: None,
            depth_boundary: false,
            open_index: None,
        };
        source_stop = Some(push_open_at(
            &mut row.open,
            GuardedPathOpenKind::BudgetExceeded,
            format!(
                "the transfer chain of {} is longer than its transfer cap; the origin is cut",
                row.selected_port.written_operand
            ),
            FrontierAt::file(&row.procedure.file),
        ));
    }
    row.transfers = transfers;
    row.source = source;
    row.source.depth_boundary |= boundary;
    // The callers' guards are in other invocations than the input row's: each
    // source gets frames of its own, and a guard is the same only within a frame.
    let mut guard_frames = input.guard_frames.clone();
    for from in [Some(actual), through].into_iter().flatten() {
        let base = guard_frames
            .iter()
            .copied()
            .max()
            .map_or(1, |most| most + 1);
        for (guard, frame) in from.row.guards.iter().zip(&from.guard_frames) {
            let frame = base + frame;
            let known = row
                .guards
                .iter()
                .zip(&guard_frames)
                .any(|(held, held_frame)| *held_frame == frame && held == guard);
            if !known {
                row.guards.push(guard.clone());
                guard_frames.push(frame);
            }
        }
        if from.row.feasibility != GuardedPathFeasibility::ConstantProven {
            row.feasibility = GuardedPathFeasibility::RepresentedCfgPath;
        }
    }
    // A caller's decisions and loops are in another procedure than the row's, and
    // neither is merged into it: the row says so, as for a fold in a callee.
    if [Some(actual), through].into_iter().flatten().any(|from| {
        !from.row.alternatives.is_empty()
            || !from.row.collapsed_branches.is_empty()
            || !from.row.loops.is_empty()
    }) {
        push_open_at(
            &mut row.open,
            GuardedPathOpenKind::SemanticGap,
            ROUTE_FOLD_GAP.to_owned(),
            FrontierAt::file(&row.procedure.file),
        );
    }
    let mut frames = vec![GuardedPathCallFrame {
        depth: 1,
        call_site: call_site.clone(),
        callee: input.row.procedure.clone(),
        bindings: edge.bindings.clone(),
        async_mode: GuardedPathAsyncMode::Sync,
    }];
    for from in [through, Some(actual)].into_iter().flatten() {
        frames.extend(from.row.call_frames.iter().cloned().map(|mut inner| {
            inner.depth = inner.depth.saturating_add(1);
            inner
        }));
    }
    row.call_frames = frames;
    reindex(&mut row, source_stop, None);
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.callers.v1");
    digest.push(input.row.transfer_id.as_bytes());
    digest.push(actual.row.transfer_id.as_bytes());
    digest.push(
        through
            .map_or("-", |t| t.row.transfer_id.as_str())
            .as_bytes(),
    );
    digest.push(&[input.row.depth_requested]);
    push_frames(&mut digest, &row.call_frames);
    row.transfer_id = digest.finish().to_string();
    let mut sort_key = input.sort_key.clone();
    sort_key.extend_from_slice(piece);
    TransferDraft {
        sort_key,
        row,
        location: input.location.clone(),
        cut_cap,
        enter: None,
        actual_of: None,
        callers_of: None,
        route_quiet: input.route_quiet
            && actual.route_quiet
            && through.is_none_or(|through| through.route_quiet),
        guard_frames,
        charged: 0,
    }
}
