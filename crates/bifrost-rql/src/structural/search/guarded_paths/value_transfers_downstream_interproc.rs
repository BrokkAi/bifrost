//! Downstream value transfers through calls: a traced value that reaches a
//! call argument or receiver while depth remains enters each proven callee at
//! the formal that actual binds, and the callee's own downstream rows are
//! composed onto the caller's row. A traced value that a procedure returns
//! is followed, while depth remains, into each proven caller at the exact
//! call site and traced there from the call's result; a callee that returns
//! the value an actual handed it continues at that call's result in the
//! entering caller. Caller frames list outermost first, then the frames of
//! calls entered from there in crossing order.
//!
//! The walk is outgoing from the seed. A call is resolved lazily, on one
//! `Arena`, by the ICFG provider (`interproc::resolve_call` and its caps), and
//! only proven synchronous Rust workspace bodies are entered. Every other
//! outcome keeps the row open with the reason. A callee's rows for one formal
//! are computed the same way one level lower, on demand, each by one owner that
//! releases it when it is consumed; the number of nested summaries one walk makes
//! is bounded. Nothing here closes a row that was
//! open: a composed row carries every frontier of the caller row and of the
//! callee row, and every target of a call yields its own rows or its own open
//! row, never an open row only when the others gave none.
//!
//! Every stop is accumulated order-independently in [`Stops`]: a cancellation
//! anywhere dominates and returns no row, while budget and content causes stay
//! side by side so neither can suppress the other. One [`finish_row`] builds
//! each row the walk makes: it applies the transfer cap once, keeps only the
//! call frames whose step into the formal survives, reindexes the endpoints and
//! derives the row identity from everything the row now claims.

use super::consumers::call_result_source;
use super::interproc::{
    Arena, Callers, MAX_CHAINS, Report, actual_position, callers_of, resolve_call,
};
use super::traverse::push_open;
use super::value_transfers::{
    FrontierAt, ROW_TRANSFER_CAP, finalize_row, frontier_at, push_row_identity, row_bytes,
};
use super::value_transfers_downstream::{
    Draft, Enter, LocalMeter, downstream_work_stop, project_local_paths,
};
use super::value_transfers_interproc::{
    arm_selections, callee_reference, is_binary_guard, is_rust, stop_of,
};
use super::*;
use crate::analyzer::semantic::{CallSiteId, DurableProcedureKey, LengthDelimitedDigest};
use brokk_bifrost_rql_api::structural::results::{
    ContractPort, ValueTransferEndpoint, ValueTransferEndpointKind, ValueTransferProof,
    ValueTransferStep, ValueTransferTag,
};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use tree_sitter::Node;

type Account<'s, 'q> = super::super::semantic::GuardedPathsResidentAccount<'s, 'q>;

/// The witness work one provider resolution is charged, in the units of the
/// local projections' meter, so a walk through many calls ends at the same
/// allowance as one through many routes.
const RESOLUTION_COST: usize = 64;

/// The most nested summaries one walk makes, which bounds the work repeated
/// calls of one callee cause. Overflow is an operational budget cut.
const MAX_NESTED_SUMMARIES: usize = 256;

/// What every row held in the walk's account reserves for the frontiers a stop
/// may attach to it after the budget is spent: one for the budget cause and one
/// for the content cause. `Stops::frontiers` asserts its bound.
const CUT_FRONTIER_RESERVE: usize = 1024;

/// What a row held by the walk is charged: its own bytes and the reserve.
fn charge_of(row: &CodeQueryValueTransfer) -> usize {
    row_bytes(row) + CUT_FRONTIER_RESERVE
}

/// The heap a set of stop frontiers adds to a row, by capacity. The reserve
/// covers one row's budget and content category frontiers.
fn stop_frontier_bytes(stops: &[(GuardedPathOpenKind, String)]) -> usize {
    stops.iter().map(|(_, detail)| detail.len()).sum::<usize>()
        + stops.len() * 2 * std::mem::size_of::<GuardedPathOpenFrontier>()
}

#[cfg(test)]
thread_local! {
    /// The intermediate row allowance, lowered by a test to reach it.
    pub(super) static ROW_ALLOWANCE: Cell<usize> = const { Cell::new(MAX_CHAINS) };
    /// The resident bytes the seed's rows hold once every one of them keeps
    /// its cut reserve.
    pub(super) static SEED_RESERVED: Cell<usize> = const { Cell::new(0) };
    /// The headroom a test leaves above the seed rows' cut reserve, in bytes:
    /// setting it lowers the resident limit right after the reserves are taken,
    /// so they fit but anything charged after them is refused.
    pub(super) static POST_RESERVE_HEADROOM: Cell<Option<usize>> = const { Cell::new(None) };
    /// A test makes the resident account refuse a callee's rows, so the caller
    /// prefix stands in for them with the callee's procedure-level gaps.
    pub(super) static REFUSE_CALLEE_ROWS: Cell<bool> = const { Cell::new(false) };
    /// A test cancels the report once caller discovery returns, reaching the
    /// cancellation that the token and caller relation report without the
    /// walk's own stop.
    pub(super) static CANCEL_CALLER_DISCOVERY: Cell<bool> = const { Cell::new(false) };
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

/// What the walk needs beyond one procedure's summary.
pub(super) struct Ambient<'a> {
    pub(super) analyzer: &'a dyn IAnalyzer,
    pub(super) token: QueryToken<'a>,
    pub(super) cancel: &'a CancellationToken,
    pub(super) language: &'static str,
}

/// Where a procedure's downstream rows start.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Start {
    /// A formal an actual binds: `None` is the receiver.
    Formal(Option<u32>),
    /// The result of a call, continuing the return of an entered callee in
    /// its caller. `returns` is inherited from the invocation being
    /// continued in: when that invocation was itself entered from a call
    /// result whose returns continue in its callers, a value this walk
    /// returns continues there too; from a formal, a value it returns
    /// stays returned, and the walk that entered the caller continues it.
    Continued { call: CallSiteId, returns: bool },
    /// The result of a call that enters the procedure the walk returned
    /// from. A value it returns continues in its own callers.
    Called(CallSiteId),
}

impl Start {
    /// Whether a value this invocation returns continues in its callers.
    fn continues_to_callers(self) -> bool {
        match self {
            Start::Formal(_) => false,
            Start::Continued { returns, .. } => returns,
            Start::Called(_) => true,
        }
    }
}

/// What finding the callers of a procedure needs beyond the walk: the call
/// budget the caller scans are charged to, which also bounds them.
pub(super) struct Discovery<'b> {
    pub(super) budget: &'b mut CodeQueryExecutionBudget,
    pub(super) limits: CodeQueryExecutionLimits,
    pub(super) seed_path: &'b str,
}

/// Why a row set is not every row there is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cut {
    /// The allowance for rows in between ran out.
    Allowance,
    /// The resident budget refused a row.
    Retention,
    /// The shared witness work allowance ran out.
    Work,
    /// A procedure's summary could not be made because an allowance refused it.
    Summary,
    /// A procedure's summary could not be made: a certified gap, not a budget.
    Content,
    /// The walk made as many nested summaries as it may.
    Summaries,
    /// The query was cancelled: nothing is entered after.
    Cancelled,
}

impl Cut {
    fn label(self) -> &'static str {
        match self {
            Self::Allowance => "at the intermediate row allowance",
            Self::Retention => "by the resident budget",
            Self::Work => "at the downstream witness work limit",
            Self::Summary => "because a procedure's summary was refused by a budget",
            Self::Content => "because a procedure's summary could not be made",
            Self::Summaries => "at the bound of nested summaries",
            Self::Cancelled => "because the query was cancelled",
        }
    }
}

/// The ways the walk stopped short, accumulated order-independently: a
/// cancellation anywhere dominates, while every budget and content cause stays
/// so neither can suppress the other's diagnostic.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Stops {
    cancelled: bool,
    /// Budget causes, by label: a set makes the merge commutative and the
    /// diagnostic deterministic.
    budget: BTreeSet<&'static str>,
    /// Procedures whose summary was a certified gap.
    content: BTreeSet<String>,
}

impl Stops {
    fn of(cut: Cut) -> Self {
        let mut stops = Self::default();
        stops.add(cut, "");
        stops
    }

    fn add(&mut self, cut: Cut, procedure: &str) {
        match cut {
            Cut::Cancelled => self.cancelled = true,
            Cut::Content => {
                self.content.insert(procedure.to_owned());
            }
            Cut::Allowance | Cut::Retention | Cut::Work | Cut::Summary | Cut::Summaries => {
                self.budget.insert(cut.label());
            }
        }
    }

    /// A cancellation in either set dominates; otherwise the causes are a union.
    fn merge(&mut self, other: Self) {
        self.cancelled |= other.cancelled;
        self.budget.extend(other.budget);
        self.content.extend(other.content);
    }

    #[cfg(test)]
    fn merged(mut self, other: Self) -> Self {
        self.merge(other);
        self
    }

    fn is_empty(&self) -> bool {
        !self.cancelled && self.budget.is_empty() && self.content.is_empty()
    }

    /// The frontier each cause category leaves on every row the walk keeps. A
    /// cancelled walk has none: it returns no row. The detail is per category,
    /// so a row already marked and the final pass deduplicate.
    fn frontiers(&self) -> Vec<(GuardedPathOpenKind, String)> {
        if self.cancelled {
            return Vec::new();
        }
        let mut frontiers = Vec::new();
        if !self.budget.is_empty() {
            frontiers.push((
                GuardedPathOpenKind::BudgetExceeded,
                "a row set was cut by a budget stop; the rows composed from it are incomplete"
                    .to_owned(),
            ));
        }
        if !self.content.is_empty() {
            frontiers.push((
                GuardedPathOpenKind::SemanticGap,
                "a row set was cut by a content gap; the rows composed from it are incomplete"
                    .to_owned(),
            ));
        }
        // The reserve covers both category frontiers on one row.
        let bytes = stop_frontier_bytes(&frontiers);
        assert!(
            bytes <= CUT_FRONTIER_RESERVE,
            "the walk's stop frontiers fit their reserve"
        );
        frontiers
    }

    /// Report the walk's cuts once: budget and content both, never one for the
    /// other, and only the query's own cancellation when it was cancelled.
    fn report(&self, report: &mut Report<'_>, procedure: &SemanticProcedureValue) {
        if self.cancelled {
            report.cancel();
            return;
        }
        if !self.budget.is_empty() {
            let labels = self.budget.iter().copied().collect::<Vec<_>>().join(", ");
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "value-transfers cut a row set {}; the rows composed from it are incomplete",
                    labels
                ),
                exhausted_root(
                    rel_path_string(procedure.file()),
                    procedure.wire_id(),
                    "guarded_paths/interproc_rows",
                    0,
                    0,
                ),
            );
        }
        if !self.content.is_empty() {
            let names = self
                .content
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            report.typed(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                brokk_bifrost_core::bounded_prose!(
                    "value-transfers could not make the summary of {}; the rows composed from it are incomplete",
                    names
                ),
            );
        }
    }
}

/// The rows a producer made, and the stops when it dropped any. Every producer
/// returns one, so a drop cannot go unmarked. `rows` is private: a row enters
/// only through `keep`, which takes one that is already charged, or through
/// `Walk::admit`, which charges a new one.
struct RowSet {
    rows: Vec<Draft>,
    stops: Stops,
    /// The incompleteness of the procedure `finalize_row` put on each row,
    /// kept for the row that stands in when there is none. Each frontier keeps
    /// the file and range of the callee procedure it came from.
    procedure_open: Vec<GuardedPathOpenFrontier>,
}

impl RowSet {
    fn new() -> Self {
        Self {
            rows: Vec::new(),
            stops: Stops::default(),
            procedure_open: Vec::new(),
        }
    }

    /// No row, and the stops that say why.
    fn stopped(stops: Stops) -> Self {
        Self {
            stops,
            ..Self::new()
        }
    }

    /// Keep a draft that is already charged, as it is or with only frontiers
    /// added: the same row, never a second one made from it.
    fn keep(&mut self, draft: Draft) {
        assert!(draft.charged > 0, "a kept row is charged");
        self.rows.push(draft);
    }

    /// Move in the rows of a set that was admitted whole, each with its charge.
    fn absorb(&mut self, other: RowSet) {
        self.stops.merge(other.stops);
        self.rows.extend(other.rows);
    }

    fn charged(&self) -> usize {
        self.rows.iter().map(|row| row.charged).sum()
    }
}

/// A set held in the walk's account by one owner: the bytes go back when it is
/// consumed and dropped.
struct Held<'w, 's, 'q> {
    set: RowSet,
    account: &'w Account<'s, 'q>,
}

impl Drop for Held<'_, '_, '_> {
    fn drop(&mut self) {
        let bytes = self.set.charged();
        if bytes > 0 {
            self.account.release(bytes);
        }
    }
}

struct Walk<'w, 'a, 's, 'q> {
    ambient: &'w Ambient<'w>,
    account: &'w Account<'s, 'q>,
    engine: &'w Engine<'a, 's, 'q>,
    seed: &'w SemanticProcedureValue,
    work_limit: usize,
    allowance: usize,
    composed: Cell<usize>,
    arena: RefCell<Arena>,
    /// The nested summaries made so far, against `MAX_NESTED_SUMMARIES`.
    summaries: Cell<usize>,
    meter: Cell<LocalMeter>,
    /// Every cause that cut a set, unioned as the walk goes; nothing is entered
    /// once `halted` is set.
    stops: RefCell<Stops>,
    halted: Cell<bool>,
    classification: RefCell<BTreeMap<String, BTreeSet<String>>>,
    /// Present only for a walk that follows a returned value into callers.
    discovery: Option<RefCell<Discovery<'w>>>,
    traversal: RefCell<CallTraversalCache>,
    /// The callers of each procedure, found once per walk.
    callers: RefCell<HashMap<DurableProcedureKey, Rc<Callers>>>,
    /// The call results being continued in their own procedure, outermost
    /// first: one is never continued inside itself.
    continuing: RefCell<Vec<(DurableProcedureKey, CallSiteId)>>,
}

/// Replace each seed row that ends at a call argument with the rows of the
/// callees it enters, to `depth` frames. `rows` are the seed's own rows at
/// `depth`, charged; the result is every row, entered or not. The walk's stops
/// are reported once, and mark every row it keeps.
#[allow(clippy::too_many_arguments)]
pub(super) fn enter_callees<'s, 'q>(
    ambient: &Ambient<'_>,
    account: &Account<'s, 'q>,
    report: &mut Report<'_>,
    seed: &SemanticProcedureValue,
    depth: u8,
    cap: usize,
    meter: LocalMeter,
    seed_work_cut: bool,
    rows: Vec<Draft>,
    classification: &mut BTreeMap<String, BTreeSet<String>>,
    engine: &Engine<'_, 's, 'q>,
    mut discovery: Option<Discovery<'_>>,
) -> Vec<Draft> {
    // The seed invocation's returns continue in its callers only in a walk
    // that enumerates them (the return port); every other seed's return is
    // its terminal sink.
    let seed_to_callers = discovery.is_some();
    let walk = Walk {
        ambient,
        account,
        engine,
        seed,
        work_limit: super::value_transfers_downstream::work_limit(cap),
        allowance: row_allowance(),
        composed: Cell::new(0),
        arena: RefCell::new(Arena::new(seed)),
        summaries: Cell::new(0),
        meter: Cell::new(meter),
        stops: RefCell::new(Stops::default()),
        halted: Cell::new(false),
        classification: RefCell::new(BTreeMap::new()),
        discovery: discovery.as_mut().map(|found| {
            RefCell::new(Discovery {
                budget: &mut *found.budget,
                limits: found.limits,
                seed_path: found.seed_path,
            })
        }),
        traversal: RefCell::new(CallTraversalCache::default()),
        callers: RefCell::new(HashMap::default()),
        continuing: RefCell::new(Vec::new()),
    };
    if seed_work_cut {
        // The seed's own projection reports its work stop: nothing is entered
        // after it, and the port's work tail marks the rows.
        walk.halted.set(true);
    }
    // Each seed row reserves for the frontiers a stop may attach to it. A row the
    // account cannot reserve for is dropped, with the cut recorded: it would
    // otherwise grow past what was admitted.
    let mut reserved = Vec::with_capacity(rows.len());
    for mut row in rows {
        if walk.engine.charge(CUT_FRONTIER_RESERVE) {
            row.charged += CUT_FRONTIER_RESERVE;
            row.reserved = true;
            reserved.push(row);
        } else {
            walk.account.release(row.charged);
            walk.stop(Cut::Retention);
        }
    }
    #[cfg(test)]
    {
        let retained = walk.account.retained_for_test();
        SEED_RESERVED.with(|cell| cell.set(retained));
        if let Some(headroom) = POST_RESERVE_HEADROOM.with(Cell::get) {
            super::super::semantic::GUARDED_PATHS_POOL_BYTES
                .with(|limit| limit.set(retained.saturating_add(headroom)));
        }
    }
    let mut chain = vec![seed.handle.durable_key()];
    let expanded = walk.expand(report, seed, reserved, depth, seed_to_callers, &mut chain);
    walk.note(&expanded.stops);
    let stops = std::mem::take(&mut *walk.stops.borrow_mut());
    if stops.cancelled || report.cancelled || ambient.cancel.is_cancelled() {
        // A cancelled walk keeps no row and attaches no frontier: the query's
        // own cancellation stands, and every held row gives its bytes back.
        report.cancel();
        for row in expanded.rows {
            walk.account.release(row.charged);
        }
        return Vec::new();
    }
    stops.report(report, seed);
    let frontiers = stops.frontiers();
    let mut kept = Vec::with_capacity(expanded.rows.len());
    for row in expanded.rows {
        // Every row the walk kept paid the cut reserve: attaching the walk's
        // stop frontiers is what it was reserved for.
        kept.push(finish_reserved_stop(row, &frontiers));
    }
    for (kind, details) in walk.classification.take() {
        classification.entry(kind).or_default().extend(details);
    }
    kept
}

/// A callee a call enters.
struct Entered {
    procedure: SemanticProcedureValue,
    bindings: Vec<GuardedPathBinding>,
    /// Why the transfer into it proves less than a plain binding: the call and
    /// the callee disagree about conversions of the actual.
    partial: Option<String>,
}

/// What resolving one call gave.
struct Resolved {
    entered: Vec<Entered>,
    /// Why the call is not fully entered: dispatch findings, a deferred body, or
    /// no workspace body at all.
    opens: Vec<(GuardedPathOpenKind, String)>,
}

impl<'w, 'a, 's, 'q> Walk<'w, 'a, 's, 'q> {
    fn expand(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        drafts: Vec<Draft>,
        remaining: u8,
        to_callers: bool,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        let mut out = RowSet::new();
        for draft in drafts {
            // A returned value at the depth bound goes no further.
            if draft.returns && remaining == 0 {
                out.keep(depth_bounded(draft));
                continue;
            }
            let enter = draft.enter.clone().filter(|_| remaining > 0);
            if enter.is_none() && !draft.returns {
                out.keep(draft);
                continue;
            }
            // A cancellation is the query's own operational cause.
            if self.ambient.cancel.is_cancelled() || report.cancelled {
                self.stop(Cut::Cancelled);
            }
            if self.halted.get() {
                let stops = self.stops.borrow();
                let cancelled = stops.cancelled;
                let mut frontiers = if cancelled {
                    Vec::new()
                } else {
                    stops.frontiers()
                };
                drop(stops);
                if cancelled {
                    // Every row is released when the cancelled walk returns.
                    out.keep(draft);
                    continue;
                }
                if frontiers.is_empty() {
                    // The seed's own work cut halted the walk before this call:
                    // the seed's work tail marks the same frontier, and a row
                    // that still had a call to enter stops there.
                    frontiers.push(downstream_work_stop());
                }
                // The row stopped before entering a callee while depth remained:
                // its sink is the stop, never the closed depth boundary it had
                // before the walk stopped.
                out.keep(stopped(draft, None, &frontiers, false, None));
                continue;
            }
            match enter {
                Some(enter) => out.absorb(self.enter_call(
                    report, procedure, draft, &enter, remaining, to_callers, chain,
                )),
                None => {
                    out.absorb(self.return_to_callers(report, procedure, draft, remaining, chain))
                }
            }
        }
        out
    }

    /// Record a stop and enter nothing after it.
    fn stop(&self, cut: Cut) {
        self.stops.borrow_mut().add(cut, "");
        self.halted.set(true);
    }

    /// Record a cause of the subtree without ending the walk: a nested summary
    /// that failed does not stop the walk from entering the other targets.
    fn note(&self, stops: &Stops) {
        if stops.cancelled {
            self.stop(Cut::Cancelled);
            return;
        }
        self.stops.borrow_mut().merge(stops.clone());
    }

    /// Charge `units` of witness work to the one meter; the walk enters nothing
    /// once it is spent.
    fn spend(&self, units: usize) {
        let mut meter = self.meter.get();
        meter.states = meter.states.saturating_add(units);
        self.meter.set(meter);
        if meter.states >= self.work_limit {
            self.stop(Cut::Work);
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
        let mut guard = self.account.semantic.borrow_mut();
        let semantic: &mut SemanticQueryContext<'_> = &mut guard;
        let provider = semantic.icfg_provider();
        let mut arena = self.arena.borrow_mut();
        let resolution = resolve_call(semantic, &provider, &mut arena, procedure, call_row, true);
        self.spend(RESOLUTION_COST);
        for finding in &resolution.findings {
            // An operational cause keeps its operational kind, which the tail
            // does not report a second time as content; a cancellation is the
            // query's own cancellation.
            let cancelled = matches!(
                finding.incompleteness,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            );
            let kind = match finding.incompleteness {
                Incompleteness::Operational(_) => GuardedPathOpenKind::BudgetExceeded,
                _ => finding.kind,
            };
            if cancelled {
                report.cancel();
            } else {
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
        // A target the dispatch left without a body to enter already has its
        // typed finding (a full arena is a budget one, an unavailable artifact a
        // content one): that finding is its frontier, and a second one here
        // would turn an operational refusal into content.
        let typed = !resolution.findings.is_empty();
        for callee in resolution.callees {
            let Some(index) = callee.procedure else {
                if !typed {
                    resolved.opens.push((
                        GuardedPathOpenKind::CalleeNotEntered,
                        format!("{} is not entered", callee.name),
                    ));
                }
                continue;
            };
            match arena.live(semantic, self.seed, index) {
                Some(value) if is_rust(&value) => resolved.entered.push(Entered {
                    partial: callee.partial,
                    procedure: value,
                    bindings: callee.bindings,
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
        if resolved.entered.is_empty() && resolved.opens.is_empty() {
            resolved.opens.push((
                GuardedPathOpenKind::CalleeNotEntered,
                "the call has no proven workspace callee body (external, standard or unresolved)"
                    .to_owned(),
            ));
        }
        resolved
    }

    /// Enter the call `draft` ends at: one set of rows per proven target, each
    /// target on its own. A target that cannot be entered, or that gives no
    /// row, gives its own open row; it is never kept only as a fallback.
    #[allow(clippy::too_many_arguments)]
    fn enter_call(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        draft: Draft,
        enter: &Enter,
        remaining: u8,
        to_callers: bool,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        let resolved = self.resolve(report, procedure, enter.call);
        let mut out = RowSet::new();
        // A cancellation during resolution ends the walk with no row for this call.
        if self.ambient.cancel.is_cancelled() || report.cancelled {
            self.stop(Cut::Cancelled);
            self.account.release(draft.charged);
            return out;
        }
        if resolved.entered.is_empty() {
            match self.admit(&mut out, || {
                stopped(draft.clone(), None, &resolved.opens, true, None)
            }) {
                Ok(()) => self.account.release(draft.charged),
                // The account refused the new row; the caller prefix it was
                // made from is already charged and reserved, so it stays with
                // the walk's budget frontier instead of being discarded.
                Err(_) => out.keep(self.finish_prefix(draft)),
            }
            return out;
        }
        let call_row = procedure
            .handle
            .semantics()
            .call_site(enter.call)
            .expect("the call resolved");
        let port = match enter.ordinal {
            None => ContractPort::Receiver,
            Some(index) => ContractPort::Formal { index },
        };
        let mut draft = Some(draft);
        let mut refused = false;
        for (ordinal, target) in resolved.entered.iter().enumerate() {
            let current = draft.as_ref().expect("a refusal ends the loop");
            let key = target.procedure.handle.durable_key();
            let name = super::interproc::procedure_name(&target.procedure.handle);
            let target_id = target.procedure.wire_id();
            let frame = GuardedPathCallFrame {
                depth: 1,
                call_site: enter.site.clone(),
                callee: callee_reference(&target.procedure),
                bindings: target.bindings.clone(),
                async_mode: GuardedPathAsyncMode::Sync,
            };
            // A target the call cannot enter keeps a row of its own; the other
            // targets are unaffected.
            let failure = if chain.contains(&key) {
                Some((
                    GuardedPathOpenKind::RecursionCycle,
                    "recurrence: the call enters a procedure already on the call chain".to_owned(),
                    Some(ValueTransferEndpointKind::Recurrence),
                ))
            } else if let Some(partial) = &target.partial {
                Some((
                    GuardedPathOpenKind::SemanticGap,
                    format!("actual_binding: the transfer is partial: {partial}"),
                    None,
                ))
            } else {
                match actual_position(call_row, &target.procedure, &port) {
                    Ok(position) => {
                        assert_eq!(
                            position, enter.ordinal,
                            "the actual's position is the formal's index"
                        );
                        None
                    }
                    Err(reason) => Some((
                        GuardedPathOpenKind::CalleeNotEntered,
                        format!("actual_binding: {reason}"),
                        None,
                    )),
                }
            };
            if let Some((kind, reason, sink)) = failure {
                let mut stops = vec![(kind, format!("{name}: {reason}"))];
                stops.extend(resolved.opens.iter().cloned());
                if self
                    .admit(&mut out, || {
                        stopped(current.clone(), sink, &stops, true, Some(&target_id))
                    })
                    .is_err()
                {
                    refused = true;
                    break;
                }
                continue;
            }
            chain.push(key);
            let callee_rows = self.rows_of(
                report,
                &target.procedure,
                Start::Formal(enter.ordinal),
                remaining - 1,
                chain,
            );
            chain.pop();
            if self.stops.borrow().cancelled {
                // The draft never entered `out`; its charge goes back now, and
                // the rows already admitted are released by the caller when the
                // query's cancellation returns no row.
                self.account
                    .release(draft.take().expect("one draft").charged);
                return out;
            }
            let set = &callee_rows.set;
            self.note(&set.stops);
            out.stops.merge(set.stops.clone());
            let extra = resolved.opens.clone();
            if set.rows.is_empty() {
                // A callee with no row for the formal is never a negative:
                // nothing proves the value goes unused, and the set carries
                // the cause a row would have.
                let mut stops = if set.stops.is_empty() {
                    vec![(
                        GuardedPathOpenKind::CalleeNotEntered,
                        format!("{name} yields no downstream rows for the formal"),
                    )]
                } else {
                    set.stops.frontiers()
                };
                stops.extend(extra);
                if self
                    .admit(&mut out, || {
                        stopped_with_callee(
                            draft.as_ref().expect("open draft").clone(),
                            None,
                            &stops,
                            true,
                            &set.procedure_open,
                            None,
                        )
                    })
                    .is_err()
                {
                    refused = true;
                    break;
                }
                continue;
            }
            for (index, callee_row) in set.rows.iter().enumerate() {
                let piece = [ordinal as u32, index as u32];
                let composed = compose(
                    draft.as_ref().expect("open draft"),
                    callee_row,
                    &frame,
                    name,
                    &extra,
                    &piece,
                );
                // A callee that returns the value hands it back to this
                // call's result.
                let admitted = if composed.returns {
                    self.continue_return(
                        report, procedure, composed, enter.call, remaining, to_callers, chain,
                        &mut out,
                    )
                } else {
                    self.admit(&mut out, || composed)
                };
                if let Err(cut) = admitted {
                    if cut == Cut::Cancelled {
                        // The draft never entered `out`; its charge goes back
                        // now, and the rows already admitted are released by
                        // the caller when the query's cancellation returns no
                        // row.
                        self.account
                            .release(draft.take().expect("one draft").charged);
                        return out;
                    }
                    refused = true;
                    break;
                }
            }
            if refused {
                break;
            }
        }
        match (refused, draft.take()) {
            (true, Some(prefix)) => out.keep(self.finish_prefix(prefix)),
            (_, Some(draft)) => self.account.release(draft.charged),
            (_, None) => {}
        }
        out
    }

    /// Keep a charged caller prefix the account refused to grow past: mark it
    /// with the walk's stop frontiers, finish it again and never discard the
    /// only witness of the call. A prefix that still had a call to enter stops
    /// at that call, so its sink is the stop and not the depth boundary it had.
    fn finish_prefix(&self, draft: Draft) -> Draft {
        let frontiers = self.stops.borrow().frontiers();
        if draft.enter.is_some() || draft.returns {
            stopped(draft, None, &frontiers, false, None)
        } else {
            finish_open(draft, &frontiers)
        }
    }

    /// Charge and keep one new row. A refusal by the allowance or the resident
    /// budget cuts the set and ends the composition; holding exactly the
    /// allowance is not a cut, only the refused attempt to add one more is.
    fn admit(&self, out: &mut RowSet, build: impl FnOnce() -> Draft) -> Result<(), Cut> {
        let mut row = build();
        let bytes = charge_of(&row.row);
        let refusal = if self.composed.get() >= self.allowance {
            Some(Cut::Allowance)
        } else if !self.engine.charge(bytes) {
            Some(Cut::Retention)
        } else {
            None
        };
        if let Some(cut) = refusal {
            self.stop(cut);
            out.stops.add(cut, "");
            return Err(cut);
        }
        self.composed.set(self.composed.get() + 1);
        row.charged = bytes;
        row.reserved = true;
        out.keep(row);
        Ok(())
    }

    /// The rows of `procedure` starting at one formal (or at one call's
    /// result), at `depth`, with its own calls entered, computed now and
    /// owned by the caller, which gives their bytes back by dropping the set.
    fn rows_of(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        start: Start,
        depth: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> Held<'w, 's, 'q> {
        let held = |set| Held {
            set,
            account: self.account,
        };
        if self.ambient.cancel.is_cancelled() {
            self.stop(Cut::Cancelled);
            return held(RowSet::stopped(Stops::of(Cut::Cancelled)));
        }
        if self.halted.get() {
            return held(RowSet::stopped(self.stops.borrow().clone()));
        }
        // Each entered call makes one nested summary; the walk makes only so many.
        if self.summaries.replace(self.summaries.get() + 1) >= MAX_NESTED_SUMMARIES {
            self.stop(Cut::Summaries);
            return held(RowSet::stopped(Stops::of(Cut::Summaries)));
        }
        let mut collected = self.collect(report, procedure, start, depth);
        if collected.stops.cancelled {
            self.stop(Cut::Cancelled);
            return held(RowSet::stopped(collected.stops));
        }
        self.note(&collected.stops);
        // The nested summary's account released what it charged for the rows it
        // built: the walk holds them under one required charge of its own, and a
        // refusal drops the rows and cuts the set. Every row after this is
        // charged, so none is charged twice.
        let bytes: usize = collected.rows.iter().map(|row| charge_of(&row.row)).sum();
        #[cfg(test)]
        let refused = REFUSE_CALLEE_ROWS.with(Cell::get);
        #[cfg(not(test))]
        let refused = false;
        if refused || !self.engine.charge(bytes) {
            self.stop(Cut::Retention);
            let mut set = RowSet::stopped(Stops::of(Cut::Retention));
            set.procedure_open = std::mem::take(&mut collected.procedure_open);
            return held(set);
        }
        for row in &mut collected.rows {
            row.charged = charge_of(&row.row);
            row.reserved = true;
        }
        let stops = collected.stops.clone();
        let procedure_open = collected.procedure_open.clone();
        // A row at the depth bound is kept, or closed there if it returns.
        let mut set = self.expand(
            report,
            procedure,
            collected.rows,
            depth,
            start.continues_to_callers(),
            chain,
        );
        set.stops.merge(stops);
        set.procedure_open = procedure_open;
        held(set)
    }

    /// The rows of `procedure` starting at one formal (or at one call's
    /// result) before any callee is entered: its own summary, analyzed and
    /// released here, and uncharged.
    fn collect(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        start: Start,
        depth: u8,
    ) -> RowSet {
        let ambient = self.ambient;
        let path = rel_path_string(procedure.file());
        let (port, result_of) = match start {
            Start::Formal(None) => (Some(ContractPort::Receiver), None),
            Start::Formal(Some(index)) => (Some(ContractPort::Formal { index }), None),
            Start::Continued { call, .. } | Start::Called(call) => (None, Some(call)),
        };
        let mut guard = self.account.semantic.borrow_mut();
        let semantic: &mut SemanticQueryContext<'_> = &mut guard;
        let mut nested = Report::new(
            ambient.language,
            &mut *report.diagnostics,
            &mut *report.sink,
        );
        let provider = semantic.icfg_provider();
        let arena = Arena::new(procedure);
        let wanted = |_: GuardedPathEventKind| false;
        let caller_sites = HashMap::default();
        let needs = summary::Needs {
            wanted: &wanted,
            direction: GuardedPathDirection::Outgoing,
            depth: 0,
            pinned: None,
            caller_sites: &caller_sites,
            exit_payloads: false,
            callee_substitution: false,
            port: Some(ValueTransferPort::Input),
        };
        let account = Account::new(semantic);
        let mut rows = Vec::new();
        let mut work_cut = None;
        let mut notes = BTreeSet::new();
        let mut meter = self.meter.get();
        let summarized = summary::summarize_live(
            ambient.analyzer,
            ambient.token,
            &account,
            &provider,
            ambient.cancel,
            &mut nested,
            &arena,
            procedure,
            &needs,
            &mut |builder, semantic, account| {
                project_local_paths(
                    builder,
                    semantic,
                    account,
                    ValueTransferPort::Input,
                    port.as_ref(),
                    result_of,
                    depth,
                    self.allowance + 1,
                    self.work_limit,
                    &mut meter,
                    &mut rows,
                    &mut work_cut,
                    &mut notes,
                )
            },
        );
        self.meter.set(meter);
        // Why a summary could not be made is the typed cause its producer
        // reported, never inferred from text.
        let failure = |nested: &Report<'_>| {
            let mut stops = Stops::default();
            match nested.stop {
                Some(Incompleteness::Operational(DerivationExecutionCause::Cancelled)) => {
                    stops.cancelled = true
                }
                Some(Incompleteness::ConfiguredCap | Incompleteness::Operational(_)) => {
                    stops.add(Cut::Summary, "")
                }
                Some(Incompleteness::Content) | None => stops.add(
                    Cut::Content,
                    super::interproc::procedure_name(&procedure.handle),
                ),
            }
            stops
        };
        let summarized = match summarized {
            Some(summarized) => summarized,
            None => {
                report.cancelled |= nested.cancelled;
                return RowSet::stopped(failure(&nested));
            }
        };
        let engine = Engine::new(
            &account,
            summarized.summaries,
            summarized.states,
            summarized.truncation,
        );
        let Some(summary) = engine.try_summary(0) else {
            report.cancelled |= nested.cancelled;
            return RowSet::stopped(failure(&nested));
        };
        // A summary a cancellation cut short has rows that are not the answer:
        // they are dropped, and the cancellation is the cause, never a budget.
        if ambient.cancel.is_cancelled()
            || engine.truncation == super::traverse::Truncation::Cancelled
        {
            report.cancelled |= nested.cancelled;
            return RowSet::stopped(Stops::of(Cut::Cancelled));
        }
        let mut classification = self.classification.borrow_mut();
        for (kind, detail) in &summary.classification {
            classification
                .entry(format!("{kind:?}"))
                .or_default()
                .insert(detail.clone());
        }
        if !notes.is_empty() {
            classification
                .entry(format!("{:?}", GuardedPathOpenKind::TraceOpen))
                .or_default()
                .extend(notes);
        }
        let mut set = RowSet::new();
        if engine.truncation == super::traverse::Truncation::Cancelled {
            report.cancelled |= nested.cancelled;
            set.stops.add(Cut::Cancelled, "");
        } else if engine.truncation != super::traverse::Truncation::None {
            set.stops.add(Cut::Summary, "");
        } else if work_cut.is_some() {
            set.stops.add(Cut::Work, "");
        } else if rows.len() > self.allowance {
            rows.truncate(self.allowance);
            set.stops.add(Cut::Allowance, "");
        }
        rows.sort_by(|a, b| a.key.cmp(&b.key));
        for mut row in rows {
            finalize_row(&mut row.row, &summary.procedure_open, &path);
            // What the nested account charged went with it.
            row.charged = 0;
            // A value this invocation returns continues in its callers when
            // the invocation was entered from a call result whose returns
            // do: directly for a called caller, and inherited through a
            // continued callee return in such an invocation.
            row.returns = start.continues_to_callers()
                && row.row.sink.kind == ValueTransferEndpointKind::Returned
                && row.row.sink.open_index.is_none();
            row.open_frames = vec![0; row.row.open.len()];
            set.rows.push(row);
        }
        set.procedure_open = summary
            .procedure_open
            .iter()
            .map(|open| {
                // A procedure-level gap is located in its own procedure: the
                // range is the callee's, so it is paired with the callee file
                // and never with a caller's actual.
                let site = open.range.map(|range| GuardedPathSiteRef {
                    file: path.clone(),
                    range: Some(range),
                    call_site_id: None,
                    ast_id: None,
                    snippet: None,
                });
                frontier_at(
                    open.kind,
                    open.detail.clone(),
                    site.as_ref()
                        .map_or_else(FrontierAt::nowhere, FrontierAt::site),
                )
            })
            .collect();
        set
    }
}

/// The position of `stop` in `open`, by the identity `push_open` keeps frontiers
/// apart by: kind and detail, and for a located semantic gap its file and range.
fn index_in(open: &[GuardedPathOpenFrontier], stop: &GuardedPathOpenFrontier) -> Option<u32> {
    let located = stop.kind == GuardedPathOpenKind::SemanticGap && stop.range.is_some();
    open.iter()
        .position(|frontier| {
            frontier.kind == stop.kind
                && frontier.detail == stop.detail
                && (!located || (frontier.file == stop.file && frontier.range == stop.range))
        })
        .map(|index| index as u32)
}

/// What a row the walk builds derives from, so a derived row never collides
/// with the row it was made from.
enum Origin<'a> {
    /// The caller row and the callee row a composition joins.
    Composed { caller: &'a str, callee: &'a str },
    /// A row's own identity before a stop was recorded on it.
    Stopped(&'a str),
}

/// Keep the values of the frames the row still reaches.
fn retain_framed<T>(
    values: Vec<T>,
    frames: Vec<u32>,
    keep: impl Fn(u32) -> bool,
) -> (Vec<T>, Vec<u32>) {
    assert_eq!(values.len(), frames.len(), "every value knows its frame");
    values
        .into_iter()
        .zip(frames)
        .filter(|(_, frame)| keep(*frame))
        .unzip()
}

/// The one builder of every row the walk makes: apply the transfer cap once,
/// keep only what the retained steps reach, then derive the call frames, the
/// endpoint indices and the identity from everything the row now claims. Every
/// step, guard, loop summary and frontier carries the frame whose invocation
/// produced it (0 is the procedure the row starts in). No other code path
/// writes `transfer_id`, `call_frames` or an endpoint `open_index` on a composed
/// or stopped row.
fn finish_row(
    draft: &mut Draft,
    origin: Origin<'_>,
    sink_stop: Option<GuardedPathOpenFrontier>,
    target_stop: Option<&str>,
) {
    let source_stop = stop_of(&draft.row, false);
    let mut sink_stop = sink_stop.or_else(|| stop_of(&draft.row, true));
    if draft.row.transfers.len() > ROW_TRANSFER_CAP {
        // The kept transfers are the source end of the chain; the sink end is cut.
        draft.row.transfers.truncate(ROW_TRANSFER_CAP);
        draft.step_frames.truncate(ROW_TRANSFER_CAP);
        draft.row.transfers_truncated = true;
        draft.row.proof = ValueTransferProof::OpenPrefix;
        let last = draft
            .row
            .transfers
            .last()
            .and_then(|step| step.site.clone());
        let frontier = frontier_at(
            GuardedPathOpenKind::BudgetExceeded,
            "transfer_cap: the sink end of this trace was cut".to_owned(),
            last.as_ref()
                .map_or_else(FrontierAt::nowhere, FrontierAt::site),
        );
        draft.row.sink = ValueTransferEndpoint {
            kind: ValueTransferEndpointKind::Open,
            written_operand: last.as_ref().and_then(|site| site.snippet.clone()),
            site: last,
            place: None,
            callee: None,
            ordinal: None,
            depth_boundary: false,
            open_index: None,
        };
        draft.row.open.push(frontier.clone());
        draft.open_frames.push(0);
        sink_stop = Some(frontier);
    }
    let kept = draft
        .row
        .transfers
        .iter()
        .filter(|step| {
            matches!(
                step.tag,
                ValueTransferTag::ActualFormal | ValueTransferTag::ReturnResult
            )
        })
        .count() as u32;
    let keep = |frame: u32| frame <= kept;
    // The call frames whose crossing the row keeps; a later frame and its
    // steps, guards, loops and frontiers are no longer claimed. Frames are
    // listed outermost first, so they are kept by their crossing, which is
    // execution order, not by their position in the list.
    assert_eq!(
        draft.row.call_frames.len(),
        draft.frame_crossings.len(),
        "every call frame knows its crossing"
    );
    assert_eq!(
        draft.row.call_frames.len(),
        draft.frame_callers.len(),
        "every call frame knows its kind"
    );
    let pairs: Vec<_> = draft
        .row
        .call_frames
        .drain(..)
        .zip(draft.frame_crossings.drain(..))
        .zip(draft.frame_callers.drain(..))
        .filter(|((_, crossing), _)| *crossing <= kept)
        .collect();
    draft.row.call_frames = pairs.iter().map(|((frame, _), _)| frame.clone()).collect();
    draft.frame_crossings = pairs.iter().map(|((_, crossing), _)| *crossing).collect();
    draft.frame_callers = pairs.into_iter().map(|((_, _), caller)| caller).collect();
    // Depth is the 1-based position in the emitted list: a frame the cap
    // dropped must not leave a gap at the head of the survivors.
    for (position, frame) in draft.row.call_frames.iter_mut().enumerate() {
        frame.depth = (position + 1).min(u8::MAX as usize) as u8;
    }
    (draft.row.transfers, draft.step_frames) = retain_framed(
        std::mem::take(&mut draft.row.transfers),
        std::mem::take(&mut draft.step_frames),
        keep,
    );
    (draft.row.guards, draft.guard_frames) = retain_framed(
        std::mem::take(&mut draft.row.guards),
        std::mem::take(&mut draft.guard_frames),
        keep,
    );
    (draft.row.loops, draft.loop_frames) = retain_framed(
        std::mem::take(&mut draft.row.loops),
        std::mem::take(&mut draft.loop_frames),
        keep,
    );
    let opens = std::mem::take(&mut draft.row.open);
    let open_frames = std::mem::take(&mut draft.open_frames);
    assert_eq!(
        opens.len(),
        open_frames.len(),
        "every frontier knows its frame"
    );
    let opens: Vec<(u32, GuardedPathOpenFrontier)> = opens
        .into_iter()
        .zip(open_frames)
        .filter(|(_, frame)| keep(*frame))
        .map(|(frontier, frame)| (frame, frontier))
        .collect();
    for (_, frontier) in &opens {
        push_open(
            &mut draft.row.open,
            frontier.kind,
            frontier.detail.clone(),
            frontier.file.clone(),
            frontier.range,
        );
    }
    // A frontier one push_open merged from two frames is claimed at the
    // shallowest frame, which is the one a cap first keeps.
    draft.open_frames = draft
        .row
        .open
        .iter()
        .map(|frontier| {
            opens
                .iter()
                .filter(|(_, candidate)| {
                    candidate.kind == frontier.kind && candidate.detail == frontier.detail
                })
                .map(|(frame, _)| *frame)
                .min()
                .unwrap_or(0)
        })
        .collect();
    draft.row.source.open_index = source_stop
        .as_ref()
        .and_then(|stop| index_in(&draft.row.open, stop));
    draft.row.sink.open_index = sink_stop
        .as_ref()
        .and_then(|stop| index_in(&draft.row.open, stop));
    draft.row.complete = draft.row.open.is_empty();
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.interproc.v1");
    match origin {
        Origin::Composed { caller, callee } => {
            digest.push(caller.as_bytes());
            digest.push(callee.as_bytes());
        }
        Origin::Stopped(previous) => {
            digest.push(b"stopped");
            digest.push(previous.as_bytes());
        }
    }
    digest.push(
        draft
            .row
            .procedure
            .procedure_id
            .as_deref()
            .unwrap_or_default()
            .as_bytes(),
    );
    digest.push(draft.row.port.label().as_bytes());
    if let Some(target_stop) = target_stop {
        digest.push(target_stop.as_bytes());
    }
    push_row_identity(&draft.row, &mut digest);
    push_frames_identity(&draft.row, &mut digest);
    // The open kinds and their details are the stops this row carries, so two
    // rows stopped for different reasons never share an identity.
    for frontier in &draft.row.open {
        digest.push(format!("{:?}", frontier.kind).as_bytes());
        digest.push(frontier.detail.as_bytes());
    }
    draft.row.transfer_id = digest.finish().to_string();
}

/// Finish a row the walk already built after adding `frontiers`: every step,
/// guard and existing frontier is retained as it is, and no endpoint changes.
pub(super) fn finish_open(mut draft: Draft, frontiers: &[(GuardedPathOpenKind, String)]) -> Draft {
    for (kind, detail) in frontiers {
        // A row already open for this cause carries a frontier of the same
        // kind; a second one would only repeat it. The query diagnostic still
        // names the cause once.
        if draft.row.open.iter().any(|frontier| frontier.kind == *kind) {
            continue;
        }
        draft
            .row
            .open
            .push(frontier_at(*kind, detail.clone(), FrontierAt::nowhere()));
        draft.open_frames.push(0);
    }
    let previous = std::mem::take(&mut draft.row.transfer_id);
    finish_row(&mut draft, Origin::Stopped(&previous), None, None);
    draft.enter = None;
    draft.returns = false;
    draft
}

/// Attach stop frontiers to a row that already holds `CUT_FRONTIER_RESERVE`:
/// the reserve is the charge for them, so this never charges the resident
/// account again, and the heap they add is bounded by the reserve the row paid.
pub(super) fn finish_reserved_stop(draft: Draft, stops: &[(GuardedPathOpenKind, String)]) -> Draft {
    assert!(
        draft.reserved,
        "a row without the cut reserve is charged for its stop frontier"
    );
    assert!(
        stop_frontier_bytes(stops) <= CUT_FRONTIER_RESERVE,
        "the stop frontiers fit the row's cut reserve"
    );
    finish_open(draft, stops)
}

/// Keep `draft`, end its sink at the first of `stops` (as `sink_kind`, or an
/// open endpoint) and add every one as a frontier. The row was charged when it
/// was made; it only gains frontiers.
fn stopped(
    draft: Draft,
    sink_kind: Option<ValueTransferEndpointKind>,
    stops: &[(GuardedPathOpenKind, String)],
    located: bool,
    target_stop: Option<&str>,
) -> Draft {
    stopped_with_callee(draft, sink_kind, stops, located, &[], target_stop)
}

/// `stopped`, and the callee procedure-level frontiers `callee` the row stands
/// in for: those keep the callee file and range of each gap, never the caller's
/// actual, which only explains why the caller prefix stops.
fn stopped_with_callee(
    mut draft: Draft,
    sink_kind: Option<ValueTransferEndpointKind>,
    stops: &[(GuardedPathOpenKind, String)],
    located: bool,
    callee: &[GuardedPathOpenFrontier],
    target_stop: Option<&str>,
) -> Draft {
    assert!(
        !stops.is_empty() || !callee.is_empty(),
        "a row kept open names why"
    );
    let site = draft.row.sink.site.clone();
    let mut first = None;
    for (kind, detail) in stops {
        // A budget frontier is unlocated: the reserve bounds its heap.
        let site = (located && *kind != GuardedPathOpenKind::BudgetExceeded)
            .then_some(site.as_ref())
            .flatten();
        let frontier = frontier_at(
            *kind,
            detail.clone(),
            site.map_or_else(FrontierAt::nowhere, FrontierAt::site),
        );
        first.get_or_insert_with(|| frontier.clone());
        draft.row.open.push(frontier);
        draft.open_frames.push(0);
    }
    for frontier in callee {
        first.get_or_insert_with(|| frontier.clone());
        draft.row.open.push(frontier.clone());
        draft.open_frames.push(0);
    }
    draft.row.sink.kind = sink_kind.unwrap_or(ValueTransferEndpointKind::Open);
    draft.row.sink.depth_boundary = false;
    draft.row.proof = ValueTransferProof::OpenPrefix;
    let previous = std::mem::take(&mut draft.row.transfer_id);
    finish_row(&mut draft, Origin::Stopped(&previous), first, target_stop);
    draft.enter = None;
    draft.returns = false;
    draft
}

/// `stopped`, for one caller call site: the stops are located at that call
/// (`at`) and the call site is hashed into the row identity (`site_key`), so
/// two sites that stop the same return never share a row.
fn stopped_at_caller_site(
    mut draft: Draft,
    sink_kind: Option<ValueTransferEndpointKind>,
    stops: &[(GuardedPathOpenKind, String)],
    at: FrontierAt,
    site_key: &str,
) -> Draft {
    assert!(!stops.is_empty(), "a row kept open names why");
    let mut first = None;
    for (kind, detail) in stops {
        // A budget frontier is unlocated: the reserve bounds its heap.
        let frontier = frontier_at(
            *kind,
            detail.clone(),
            if *kind == GuardedPathOpenKind::BudgetExceeded {
                FrontierAt::nowhere()
            } else {
                at.clone()
            },
        );
        first.get_or_insert_with(|| frontier.clone());
        draft.row.open.push(frontier);
        draft.open_frames.push(0);
    }
    draft.row.sink.kind = sink_kind.unwrap_or(ValueTransferEndpointKind::Open);
    draft.row.sink.depth_boundary = false;
    draft.row.proof = ValueTransferProof::OpenPrefix;
    let previous = std::mem::take(&mut draft.row.transfer_id);
    finish_row(
        &mut draft,
        Origin::Stopped(&previous),
        first,
        Some(site_key),
    );
    draft.enter = None;
    draft.returns = false;
    draft
}

/// Where one caller call site is, and the key that names it in a stopped
/// row's identity: the caller's file, the call's range when the caller could
/// be re-acquired, and its wire id (or the dense id when it could not).
fn caller_call_site(
    caller: Option<&SemanticProcedureValue>,
    file: &str,
    site: CallSiteId,
) -> (FrontierAt, String) {
    let range = caller.and_then(|caller| {
        let sem = caller.handle.semantics();
        let call = sem.call_site(site)?;
        if super::analysis::mapping_is_synthetic(sem, call.source) {
            return None;
        }
        let span = super::analysis::mapping_span(sem, call.source);
        let source = caller.source_text();
        Some(super::super::render::range_for_offsets(
            source,
            &crate::text_utils::compute_line_starts(source),
            span.start,
            span.end,
        ))
    });
    let wire = caller.and_then(|caller| {
        caller
            .handle
            .call_site_handle(site)
            .map(|handle| super::super::semantic::call_site_wire_id(&handle))
    });
    let site_name = wire.clone().unwrap_or_else(|| format!("{site:?}"));
    let key = format!("{file}|{range:?}|{site_name}");
    let site_ref = GuardedPathSiteRef {
        file: file.to_owned(),
        range,
        call_site_id: wire,
        ast_id: None,
        snippet: None,
    };
    (FrontierAt::site(&site_ref), key)
}

/// Compose the caller row `r`, which ends at an argument of the call `frame`
/// enters, with the callee row `s` that starts at the formal the argument
/// binds: the caller's origin and transfers, the step into the formal, then the
/// callee's transfers and its sink.
fn compose(
    r: &Draft,
    s: &Draft,
    frame: &GuardedPathCallFrame,
    callee: &str,
    extra: &[(GuardedPathOpenKind, String)],
    piece: &[u32],
) -> Draft {
    assert!(
        r.row.call_frames.is_empty(),
        "a row that enters a call has crossed none yet"
    );
    let mut row = r.row.clone();
    let mut transfers = r.row.transfers.clone();
    transfers.push(ValueTransferStep {
        tag: ValueTransferTag::ActualFormal,
        site: r.row.sink.site.clone(),
        path: Vec::new(),
    });
    let mut step_frames = vec![0; r.row.transfers.len()];
    step_frames.push(1);
    transfers.extend(s.row.transfers.iter().cloned());
    step_frames.extend(s.step_frames.iter().map(|frame| frame + 1));
    // The callee's guards are another invocation's: each gets frames of its own,
    // so one site in two invocations is two guards and never cancels.
    let mut guards = r.row.guards.clone();
    guards.extend(s.row.guards.iter().cloned());
    let mut guard_frames = r.guard_frames.clone();
    guard_frames.extend(s.guard_frames.iter().map(|frame| frame + 1));
    // The callee's loop summaries are another invocation's and are not
    // attributed across the call: they leave one open frontier instead.
    let callee_loops = !s.row.loops.is_empty();
    let mut opens = r.row.open.clone();
    opens.extend(s.row.open.iter().cloned());
    let mut open_frames = r.open_frames.clone();
    open_frames.extend(s.open_frames.iter().map(|frame| frame + 1));
    for (kind, detail) in extra {
        opens.push(frontier_at(
            *kind,
            detail.clone(),
            FrontierAt::site(&frame.call_site),
        ));
        open_frames.push(0);
    }
    // The cap is applied once, by `finish_row`.
    let sink_stop = stop_of(&s.row, true);
    // A decision folded in the callee row has no shared guard list to index:
    // it is not merged, and the row says so.
    if !s.row.alternatives.is_empty() || !s.row.collapsed_branches.is_empty() {
        opens.push(frontier_at(
            GuardedPathOpenKind::SemanticGap,
            "route_fold_across_calls: a decision folded in a callee row is not merged with the caller's guards".to_owned(),
            FrontierAt::nowhere(),
        ));
        open_frames.push(1);
    }
    if callee_loops {
        opens.push(frontier_at(
            GuardedPathOpenKind::SemanticGap,
            format!(
                "route_fold_across_calls: loop summaries of {callee} are not attributed across calls"
            ),
            FrontierAt::nowhere(),
        ));
        open_frames.push(1);
    }
    row.transfers = transfers;
    row.guards = guards;
    row.open = opens;
    row.sink = s.row.sink.clone();
    row.transfers_truncated = r.row.transfers_truncated || s.row.transfers_truncated;
    // The routes of the callee multiply the caller's only when its folded
    // decisions are carried; dropped into an open frontier above, they are not.
    let folded = !s.row.alternatives.is_empty() || !s.row.collapsed_branches.is_empty();
    row.route_count = if folded {
        r.row.route_count
    } else {
        r.row.route_count.saturating_mul(s.row.route_count.max(1))
    };
    if s.row.feasibility != GuardedPathFeasibility::ConstantProven {
        row.feasibility = GuardedPathFeasibility::RepresentedCfgPath;
    }
    row.proof = if r.row.proof == ValueTransferProof::OpenPrefix
        || s.row.proof == ValueTransferProof::OpenPrefix
    {
        ValueTransferProof::OpenPrefix
    } else {
        ValueTransferProof::Closed
    };
    // This call's frame, then the callee's own one level down. Depths count
    // positions from the outermost frame.
    row.call_frames = vec![frame.clone()];
    row.call_frames
        .extend(s.row.call_frames.iter().cloned().map(|mut inner| {
            inner.depth = inner.depth.saturating_add(1);
            inner
        }));
    for (position, call_frame) in row.call_frames.iter_mut().enumerate() {
        call_frame.depth = (position + 1).min(u8::MAX as usize) as u8;
    }
    let mut frame_crossings = vec![1];
    frame_crossings.extend(s.frame_crossings.iter().map(|crossing| crossing + 1));
    let mut frame_callers = vec![false];
    frame_callers.extend(s.frame_callers.iter().copied());
    let mut key = r.key.clone();
    key.extend_from_slice(piece);
    key.extend_from_slice(&s.key);
    let mut draft = Draft {
        key,
        row,
        location: r.location.clone(),
        enter: None,
        guard_frames,
        step_frames,
        loop_frames: r.loop_frames.clone(),
        open_frames,
        charged: 0,
        reserved: false,
        returns: false,
        frame_crossings,
        frame_callers,
    };
    finish_row(
        &mut draft,
        Origin::Composed {
            caller: &r.row.transfer_id,
            callee: &s.row.transfer_id,
        },
        sink_stop,
        None,
    );
    // The callee returns the value to its caller: the walk continues it at
    // the call's result, or says why it cannot.
    draft.returns = draft.row.sink.kind == ValueTransferEndpointKind::Returned
        && draft.row.sink.open_index.is_none();
    draft
}

/// The calls a row crosses are part of its identity: two rows that differ only
/// in the call they went through are two rows. A row that crosses none hashes
/// as it did before.
pub(super) fn push_frames_identity(
    row: &CodeQueryValueTransfer,
    digest: &mut LengthDelimitedDigest,
) {
    for frame in &row.call_frames {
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

/// The frontier of an argument whose callee the walk cannot enter at all.
pub(super) fn unentered_argument(depth: u8) -> (GuardedPathOpenKind, String) {
    (
        GuardedPathOpenKind::CalleeNotEntered,
        format!("callee_substitution_unsupported: callees are not entered at depth {depth}"),
    )
}

/// The single-segment Rust attributes a function's signature may carry
/// without making workspace caller discovery non-exhaustive. Anything else
/// (`#[unsafe(no_mangle)]`, `#[export_name(..)]`, `#[panic_handler]`, a path
/// attribute, `#[cfg_attr(..)]`) can publish the function beyond the
/// workspace or replace it, so discovery stays open.
const CALLER_CLOSED_RUST_ATTRIBUTES: &[&str] = &[
    "inline",
    "cold",
    "must_use",
    "doc",
    "allow",
    "warn",
    "deny",
    "expect",
    "cfg",
    "track_caller",
    "deprecated",
];

/// Why a Rust procedure's signature keeps caller discovery open, when it
/// does. Signature metadata does not record `#[unsafe(no_mangle)]`,
/// `#[export_name(..)]` or an `extern` ABI, so a private function can be
/// exported to foreign callers with no workspace caller to enumerate: any
/// `extern` qualifier, or any outer attribute outside
/// [`CALLER_CLOSED_RUST_ATTRIBUTES`], fails closed. A signature that cannot
/// be read fails closed too. Non-Rust procedures keep the metadata checks.
fn rust_signature_open_reason(procedure: &SemanticProcedureValue) -> Option<String> {
    if !is_rust(procedure) {
        return None;
    }
    use brokk_bifrost_core::analyzer::model::Language;
    let unreadable = || {
        Some("its Rust signature could not be read, so it cannot be proven not exported".to_owned())
    };
    let source = procedure.source_text();
    let Some(tree) = crate::analyzer::usages::get_definition::parse_tree_for_language(
        procedure.file(),
        Language::Rust,
        source,
    ) else {
        return unreadable();
    };
    let span = procedure.byte_span();
    let Some(mut function) = tree
        .root_node()
        .descendant_for_byte_range(span.start, span.end)
    else {
        return unreadable();
    };
    // Ascend to the function item, as `payload::seed_opens` does; a nested
    // closure or async block has no signature of its own to read.
    while !matches!(function.kind(), "function_item" | "function_signature_item") {
        if matches!(function.kind(), "closure_expression" | "async_block") {
            return unreadable();
        }
        let Some(parent) = function.parent() else {
            return unreadable();
        };
        function = parent;
    }
    rust_function_open_reason(function, source)
}

/// Why `function`'s signature keeps caller discovery open, when it does: an
/// `extern` qualifier under its `function_modifiers`, or an outer attribute
/// outside [`CALLER_CLOSED_RUST_ATTRIBUTES`]. Unreadable shapes fail closed.
fn rust_function_open_reason(function: Node<'_>, source: &str) -> Option<String> {
    use brokk_bifrost_rust::syntax::{outer_attributes, unwrap_attributes};
    let function = unwrap_attributes(function);
    let mut cursor = function.walk();
    for child in function.named_children(&mut cursor) {
        if child.kind() != "function_modifiers" {
            continue;
        }
        let mut stack = vec![child];
        while let Some(node) = stack.pop() {
            if matches!(node.kind(), "extern" | "extern_modifier") {
                return Some(
                    "it is an extern function, so callers outside the workspace are not enumerated"
                        .to_owned(),
                );
            }
            let mut inner = node.walk();
            stack.extend(node.children(&mut inner));
        }
    }
    // The payload inherits the nearest wrapper's attribute group; outer
    // wrappers may add more, so walk the whole wrapper chain.
    let mut node = function;
    loop {
        for attribute_item in outer_attributes(node) {
            if let Some(reason) = rust_attribute_open_reason(attribute_item, source) {
                return Some(reason);
            }
        }
        match node.parent().filter(|parent| {
            matches!(
                parent.kind(),
                "declaration_with_attribute"
                    | "expression_with_attribute"
                    | "block_expression_with_attribute"
            )
        }) {
            Some(parent) => node = parent,
            None => break,
        }
    }
    None
}

/// Why one outer attribute keeps caller discovery open: only a bare inert
/// name from [`CALLER_CLOSED_RUST_ATTRIBUTES`] is closed. Multi-segment
/// paths, `unsafe(..)` wrappers and unreadable shapes fail closed.
fn rust_attribute_open_reason(attribute_item: Node<'_>, source: &str) -> Option<String> {
    let unreadable = || "an attribute on it could not be read".to_owned();
    let Some(attribute) = attribute_item
        .named_child(0)
        .filter(|child| child.kind() == "attribute")
    else {
        return Some(unreadable());
    };
    let Some(path) = attribute.named_child(0) else {
        return Some(unreadable());
    };
    if path.kind() != "identifier" {
        return Some(
            "it carries a path attribute, so it may be published beyond the workspace".to_owned(),
        );
    }
    let Some(text) = source.get(path.start_byte()..path.end_byte()) else {
        return Some(unreadable());
    };
    let name = brokk_bifrost_core::analyzer::symbol_path::strip_raw_identifier_prefix(text.trim());
    if CALLER_CLOSED_RUST_ATTRIBUTES.contains(&name) {
        None
    } else {
        Some(format!(
            "it carries the {name} attribute, so it may be published beyond the workspace"
        ))
    }
}

/// Continuing a returned value in the callers. A returned value is followed
/// out of its procedure to the exact call sites that enter it, and traced from
/// each call's result as the depth-0 engine traces any value.
impl<'w, 'a, 's, 'q> Walk<'w, 'a, 's, 'q> {
    /// Why workspace caller discovery cannot prove it enumerates every caller
    /// of `procedure`, when it cannot: a `pub` or extern procedure can be
    /// called from outside the workspace, `main` is invoked by the runtime,
    /// a trait or trait-impl procedure can be dispatched through `dyn` or a
    /// generic caller with no named workspace call, and a procedure whose
    /// visibility was never read cannot be proven private. Only a proven
    /// private (or crate/module-scoped) inherent procedure is closed.
    fn caller_discovery_open(&self, procedure: &SemanticProcedureValue) -> Option<String> {
        if super::interproc::procedure_name(&procedure.handle) == "main" {
            return Some("main is invoked by the runtime, not by a workspace caller".to_owned());
        }
        if procedure
            .handle
            .semantics()
            .properties()
            .dispatch_extensibility
            == brokk_bifrost_core::analyzer::model::DispatchExtensibility::Open
        {
            return Some(
                "a trait dispatch can call it without a named workspace caller".to_owned(),
            );
        }
        let unit = {
            let guard = self.account.semantic.borrow_mut();
            guard.procedure_definition(procedure)
        };
        let Some(unit) = unit else {
            return Some(
                "no workspace declaration aligns with it, so its callers are unknown".to_owned(),
            );
        };
        let entries = self.ambient.analyzer.signature_metadata(&unit);
        if entries.iter().any(|entry| {
            entry.callable_linkage()
                == Some(brokk_bifrost_core::analyzer::model::CallableLinkage::External)
        }) {
            return Some("it has external linkage".to_owned());
        }
        if let Some(reason) = rust_signature_open_reason(procedure) {
            return Some(reason);
        }
        use brokk_bifrost_core::analyzer::structural::resolution::DeclaredVisibility;
        match entries
            .iter()
            .find_map(|entry| entry.callable_declared_visibility())
        {
            Some(DeclaredVisibility::Private | DeclaredVisibility::CrateOrModule) => None,
            Some(DeclaredVisibility::Public) => {
                Some("it is pub, so callers outside the workspace are not enumerated".to_owned())
            }
            _ => Some("its visibility is unread, so it cannot be proven private".to_owned()),
        }
    }

    /// The proven callers of `procedure`, found once. Their scans are charged to
    /// the query's call budget, which bounds them, and each discovery costs the
    /// walk's meter what a call resolution does. A procedure callers outside
    /// the workspace can still reach carries an `IncompleteCallers` open on
    /// every row that follows its callers, so no such row is closed by
    /// enumeration alone.
    fn callers(&self, report: &mut Report<'_>, procedure: &SemanticProcedureValue) -> Rc<Callers> {
        let key = procedure.handle.durable_key();
        if let Some(found) = self.callers.borrow().get(&key) {
            return found.clone();
        }
        let Some(discovery) = self.discovery.as_ref() else {
            // No caller budget in this walk: a returned value cannot be
            // followed, and that is an open row, never a closed return.
            return Rc::new(Callers {
                edges: Vec::new(),
                opens: vec![(
                    GuardedPathOpenKind::IncompleteCallers,
                    "callers are not enumerated in this walk".to_owned(),
                )],
            });
        };
        let not_exhaustive = self.caller_discovery_open(procedure);
        let mut discovery = discovery.borrow_mut();
        let seed_path = discovery.seed_path;
        let limits = discovery.limits;
        let mut guard = self.account.semantic.borrow_mut();
        let semantic: &mut SemanticQueryContext<'_> = &mut guard;
        let mut arena = self.arena.borrow_mut();
        let index = arena
            .index_of(&key)
            .expect("a procedure a row returns from is in the arena");
        let mut found = callers_of(
            self.ambient.analyzer,
            self.ambient.token,
            semantic,
            &mut self.traversal.borrow_mut(),
            &mut *discovery.budget,
            limits,
            self.ambient.cancel,
            report,
            &mut arena,
            procedure,
            index,
            self.seed,
            seed_path,
        );
        drop(arena);
        drop(guard);
        drop(discovery);
        self.spend(RESOLUTION_COST);
        if let Some(reason) = &not_exhaustive {
            let detail = format!(
                "{}: {reason}; workspace caller discovery is not exhaustive",
                super::interproc::procedure_name(&procedure.handle)
            );
            if !found
                .opens
                .iter()
                .any(|(kind, _)| *kind == GuardedPathOpenKind::IncompleteCallers)
            {
                found
                    .opens
                    .push((GuardedPathOpenKind::IncompleteCallers, detail.clone()));
            }
            report.typed(
                CodeQueryDiagnosticCode::CallRelationCandidatesOmitted,
                Incompleteness::Content,
                brokk_bifrost_core::bounded_prose!("value-transfers: {detail}"),
            );
        }
        let found = Rc::new(found);
        // A cancelled enumeration is the query's own, and is not kept.
        if !self.ambient.cancel.is_cancelled() {
            self.callers.borrow_mut().insert(key, found.clone());
        }
        found
    }

    /// Continue `draft`, which returns from `procedure`, in each caller: one set
    /// of rows per exact caller site, each on its own. A site that cannot be
    /// continued gives its own open row. No caller is a closed end only when the
    /// enumeration was exhaustive.
    fn return_to_callers(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        draft: Draft,
        remaining: u8,
        chain: &mut Vec<DurableProcedureKey>,
    ) -> RowSet {
        let mut out = RowSet::new();
        let name = super::interproc::procedure_name(&procedure.handle);
        let callers = self.callers(report, procedure);
        #[cfg(test)]
        if CANCEL_CALLER_DISCOVERY.with(|flag| flag.replace(false)) {
            report.cancel();
        }
        if callers.edges.is_empty() {
            let open = &callers.opens;
            match self.admit(&mut out, || {
                if open.is_empty() {
                    ended_at_return(draft.clone())
                } else {
                    stopped(draft.clone(), None, open, true, None)
                }
            }) {
                Ok(()) => self.account.release(draft.charged),
                Err(_) => {
                    out.keep(self.finish_prefix(draft));
                }
            }
            return out;
        }
        let key = procedure.handle.durable_key();
        for (ordinal, edge) in callers.edges.iter().enumerate() {
            let ordinal = ordinal as u32;
            let caller_key = self.arena.borrow().procedures[edge.caller].key.clone();
            let caller_file = rel_path_string(&self.arena.borrow().procedures[edge.caller].file);
            let caller = {
                let mut guard = self.account.semantic.borrow_mut();
                self.arena.borrow().live(&mut guard, self.seed, edge.caller)
            };
            // Where this one call site is: its stops are located there and
            // its key is hashed into each stopped row's identity, so two
            // sites stopping the same return stay distinct rows.
            let (stop_at, site_key) = caller_call_site(caller.as_ref(), &caller_file, edge.site);
            // What stops this one site, leaving the others as they are.
            let why = |kind: GuardedPathOpenKind,
                       reason: String,
                       more: &[(GuardedPathOpenKind, String)]| {
                let mut stops = vec![(kind, format!("{name}: {reason}"))];
                stops.extend(callers.opens.iter().cloned());
                stops.extend(more.iter().cloned());
                stops
            };
            macro_rules! stop {
                ($kind:expr, $reason:expr, $sink:expr, $more:expr $(,)?) => {
                    match self.admit(&mut out, || {
                        let stops = why($kind, $reason, $more);
                        stopped_at_caller_site(
                            draft.clone(),
                            $sink,
                            &stops,
                            stop_at.clone(),
                            &site_key,
                        )
                    }) {
                        Ok(()) => true,
                        Err(_) => {
                            out.keep(self.finish_prefix(draft));
                            return out;
                        }
                    }
                };
            }
            if chain.contains(&caller_key) {
                let reason = "recurrence: the caller is a procedure already on the call chain";
                if !stop!(
                    GuardedPathOpenKind::RecursionCycle,
                    reason.to_owned(),
                    Some(ValueTransferEndpointKind::Recurrence),
                    &[],
                ) {
                    return out;
                }
                continue;
            }
            let Some(caller) = caller else {
                let reason = "the caller procedure could not be re-acquired".to_owned();
                if !stop!(GuardedPathOpenKind::IncompleteCallers, reason, None, &[]) {
                    return out;
                }
                continue;
            };
            if let Err(reason) = call_result_source(caller.handle.semantics(), edge.site) {
                let reason = format!("return_result_unmapped: {reason}");
                if !stop!(
                    GuardedPathOpenKind::UnresolvedContinuation,
                    reason,
                    None,
                    &[]
                ) {
                    return out;
                }
                continue;
            }
            // The resolution of the call is the one the walk makes for every
            // call: it names the transfer into this procedure and why it may
            // prove less. Only a proven transfer is followed: `resolve_call`
            // enters proven targets only, and a partial transfer opens below
            // with no `return_result` step.
            let resolved = self.resolve(report, &caller, edge.site);
            let Some(target) = resolved
                .entered
                .iter()
                .find(|entered| entered.procedure.handle.durable_key() == key)
            else {
                let reason = "the call site is not a proven call of this procedure".to_owned();
                if !stop!(
                    GuardedPathOpenKind::IncompleteDispatch,
                    reason,
                    None,
                    &resolved.opens,
                ) {
                    return out;
                }
                continue;
            };
            if let Some(partial) = &target.partial {
                let reason = format!("return_result: the transfer is partial: {partial}");
                if !stop!(
                    GuardedPathOpenKind::SemanticGap,
                    reason,
                    None,
                    &resolved.opens,
                ) {
                    return out;
                }
                continue;
            }
            chain.push(caller_key);
            let caller_rows = self.rows_of(
                report,
                &caller,
                Start::Called(edge.site),
                remaining - 1,
                chain,
            );
            chain.pop();
            self.note(&caller_rows.set.stops);
            out.stops.merge(caller_rows.set.stops.clone());
            // A cancelled computation's rows are partial: none is composed.
            if self.stops.borrow().cancelled || self.ambient.cancel.is_cancelled() {
                self.stop(Cut::Cancelled);
                self.account.release(draft.charged);
                return out;
            }
            let set = &caller_rows.set;
            let mut extra = resolved.opens.clone();
            extra.extend(callers.opens.iter().cloned());
            extra.extend(set.stops.frontiers());
            let call_site = set.rows.first().and_then(|first| {
                let mut site = first.row.selected_port.site.clone()?;
                site.call_site_id = caller
                    .handle
                    .call_site_handle(edge.site)
                    .map(|handle| super::super::semantic::call_site_wire_id(&handle));
                Some(site)
            });
            let Some(call_site) = call_site else {
                // No row to name the call (or a call with no source): nothing
                // proves the value goes unused, and the set carries the
                // procedure-level incompleteness a row would have.
                let mut stops = extra.clone();
                if set.stops.is_empty() {
                    stops.insert(
                        0,
                        (
                            GuardedPathOpenKind::MissingEventLocation,
                            "the call's result has no traced row at a source location".to_owned(),
                        ),
                    );
                }
                match self.admit(&mut out, || {
                    stopped_with_callee(
                        draft.clone(),
                        None,
                        &stops,
                        true,
                        &set.procedure_open,
                        Some(&site_key),
                    )
                }) {
                    Ok(()) => {}
                    Err(_) => {
                        out.keep(self.finish_prefix(draft));
                        return out;
                    }
                }
                continue;
            };
            let frame = GuardedPathCallFrame {
                depth: 1,
                call_site,
                callee: callee_reference(procedure),
                bindings: edge.bindings.clone(),
                async_mode: GuardedPathAsyncMode::Sync,
            };
            for (index, caller_row) in set.rows.iter().enumerate() {
                let piece = [ordinal, index as u32];
                if self
                    .admit(&mut out, || {
                        compose_return(&draft, caller_row, Some(&frame), &extra, &piece)
                    })
                    .is_err()
                {
                    out.keep(self.finish_prefix(draft));
                    return out;
                }
            }
        }
        self.account.release(draft.charged);
        out
    }

    /// Continue `composed`, a row that ends where an entered callee returns its
    /// value, at the result of the call that entered it, in the same invocation
    /// of `procedure`. A continuation that does not fit leaves the open
    /// frontier; the row is never dropped.
    #[allow(clippy::too_many_arguments)]
    fn continue_return(
        &self,
        report: &mut Report<'_>,
        procedure: &SemanticProcedureValue,
        composed: Draft,
        call: CallSiteId,
        remaining: u8,
        to_callers: bool,
        chain: &mut Vec<DurableProcedureKey>,
        out: &mut RowSet,
    ) -> Result<(), Cut> {
        let unresolved = |why: &str| {
            (
                GuardedPathOpenKind::UnresolvedContinuation,
                format!("return_result_unresolved: {why}"),
            )
        };
        let key = (procedure.handle.durable_key(), call);
        if let Err(reason) = call_result_source(procedure.handle.semantics(), call) {
            return self.admit(out, || {
                stopped(composed, None, &[unresolved(reason)], true, None)
            });
        }
        if self.continuing.borrow().contains(&key) {
            return self.admit(out, || {
                stopped(
                    composed,
                    None,
                    &[unresolved(
                        "the call's result is already being continued by an outer return",
                    )],
                    true,
                    None,
                )
            });
        }
        self.continuing.borrow_mut().push(key);
        let rows = self.rows_of(
            report,
            procedure,
            Start::Continued {
                call,
                returns: to_callers,
            },
            remaining,
            chain,
        );
        self.continuing.borrow_mut().pop();
        self.note(&rows.set.stops);
        out.stops.merge(rows.set.stops.clone());
        if self.stops.borrow().cancelled || self.ambient.cancel.is_cancelled() {
            self.stop(Cut::Cancelled);
            return Err(Cut::Cancelled);
        }
        let set = &rows.set;
        let extra = set.stops.frontiers();
        if set.rows.is_empty() {
            let mut stops = vec![unresolved("the call's result has no downstream row")];
            stops.extend(extra.iter().cloned());
            return self.admit(out, || {
                stopped_with_callee(composed, None, &stops, true, &set.procedure_open, None)
            });
        }
        let mut unproven = None;
        for (index, result_row) in set.rows.iter().enumerate() {
            match pairing(&composed, result_row) {
                Pairing::Fits => {
                    self.admit(out, || {
                        compose_return(&composed, result_row, None, &extra, &[index as u32])
                    })?;
                }
                Pairing::Contradicts(reason) | Pairing::Unproven(reason) => {
                    unproven.get_or_insert(reason);
                }
            }
        }
        // A pairing that is not proven keeps the row open, once.
        match unproven {
            Some(reason) => self.admit(out, || {
                stopped(
                    composed,
                    None,
                    &[(GuardedPathOpenKind::SemanticGap, reason)],
                    true,
                    None,
                )
            }),
            None => Ok(()),
        }
    }
}

/// How a row's route and the route that continues it fit one execution.
enum Pairing {
    Fits,
    /// A branch that runs once in the frame is taken one way on one route and
    /// the other way on the other: no execution is proven to have both.
    Contradicts(String),
    Unproven(String),
}

/// The guards of two rows in one invocation (frame 0 of each), compared site
/// by site. Only a binary condition decides a fit or a contradiction; two
/// different guards at one site of any other kind are not proven to fit. An
/// N-way selection (a match arm, a switch case) is identified by its own
/// range, so two routes through different arms never meet at one site: when
/// both routes select arms and the selections differ, the pairing is
/// unproven, never a fit.
fn pairing(held: &Draft, taken: &Draft) -> Pairing {
    let folded = |draft: &Draft| {
        !draft.row.alternatives.is_empty() || !draft.row.collapsed_branches.is_empty()
    };
    // Both routes explicitly select arms, and not the same ones: that
    // mismatch is proven from their guards alone, so it is the reported
    // reason even when a route also folds a decision. A binary
    // contradiction below still takes precedence over it.
    let (held_arms, taken_arms) = (
        arm_selections(&held.row.guards, &held.guard_frames),
        arm_selections(&taken.row.guards, &taken.guard_frames),
    );
    let arm_mismatch = !held_arms.is_empty() && !taken_arms.is_empty() && held_arms != taken_arms;
    if (folded(held) || folded(taken)) && !arm_mismatch {
        return Pairing::Unproven(
            "route_fold_across_calls: a decision folded in either route is not paired guard by guard"
                .to_owned(),
        );
    }
    let own = |draft: &Draft| -> Vec<GuardedPathGuard> {
        draft
            .row
            .guards
            .iter()
            .zip(&draft.guard_frames)
            .filter(|(_, frame)| **frame == 0)
            .map(|(guard, _)| guard.clone())
            .collect()
    };
    let looped = !held.row.loops.is_empty() || !taken.row.loops.is_empty();
    let mut contradiction = None;
    for before in own(held) {
        for after in own(taken) {
            if (&before.file, before.range) != (&after.file, after.range)
                || before.kind != after.kind
            {
                continue;
            }
            if is_binary_guard(before.kind) && before.polarity.is_some() && after.polarity.is_some()
            {
                if before.polarity == after.polarity {
                    continue;
                }
                // A site in a loop can run again with the other polarity.
                if looped {
                    return Pairing::Unproven(
                        "guard_polarity_across_iterations: a guard is taken both ways and its polarity across iterations is unproven"
                            .to_owned(),
                    );
                }
                contradiction = Some(
                    "guard_contradiction: a guard evaluated once is taken both ways on the two routes".to_owned(),
                );
            } else if before != after {
                return Pairing::Unproven(
                    "guard_pairing_unproven: two different guards of a kind that is not a yes or no test meet at one site".to_owned(),
                );
            }
        }
    }
    // An N-way selection is not a polarity at a site: two routes that each
    // select arms, and not the same ones, are not shown to be on one
    // execution. A contradiction above keeps the existing precedence.
    if contradiction.is_none() && arm_mismatch {
        return Pairing::Unproven(
            "match_arm_pairing: arm selection across the paired routes is not paired".to_owned(),
        );
    }
    contradiction.map_or(Pairing::Fits, Pairing::Contradicts)
}

/// The deepest invocation frame a row's values belong to.
fn max_frame(draft: &Draft) -> u32 {
    draft
        .step_frames
        .iter()
        .chain(&draft.guard_frames)
        .chain(&draft.loop_frames)
        .chain(&draft.open_frames)
        .copied()
        .max()
        .unwrap_or(0)
}

/// The crossings (steps into a formal and steps out to a call result) a
/// transfer list makes, in execution order.
fn crossing_steps(transfers: &[ValueTransferStep]) -> u32 {
    transfers
        .iter()
        .filter(|step| {
            matches!(
                step.tag,
                ValueTransferTag::ActualFormal | ValueTransferTag::ReturnResult
            )
        })
        .count() as u32
}

/// A returned value the requested depth does not follow into a caller.
fn depth_bounded(mut draft: Draft) -> Draft {
    draft.returns = false;
    draft.row.sink.kind = ValueTransferEndpointKind::DepthBoundary;
    draft.row.sink.depth_boundary = true;
    draft.row.sink.open_index = None;
    let previous = std::mem::take(&mut draft.row.transfer_id);
    finish_row(&mut draft, Origin::Stopped(&previous), None, None);
    draft.enter = None;
    draft
}

/// A returned value no caller receives, because the enumeration of callers was
/// exhaustive and found none.
fn ended_at_return(mut draft: Draft) -> Draft {
    draft.returns = false;
    draft.row.sink.kind = ValueTransferEndpointKind::Returned;
    draft.row.sink.depth_boundary = false;
    let previous = std::mem::take(&mut draft.row.transfer_id);
    finish_row(&mut draft, Origin::Stopped(&previous), None, None);
    draft.enter = None;
    draft
}

/// Compose the row `r`, which ends where a value is returned, with the row `s`
/// that traces the call's result from there. `frame` is the call from the
/// caller into the procedure `r` returns from, with the caller's own frame for
/// `s`; without one, `s` continues in the invocation `r` is already in.
/// Caller frames list outermost first, then outgoing frames in crossing
/// order, with `depth` the 1-based position in that list.
fn compose_return(
    r: &Draft,
    s: &Draft,
    frame: Option<&GuardedPathCallFrame>,
    extra: &[(GuardedPathOpenKind, String)],
    piece: &[u32],
) -> Draft {
    let mut row = r.row.clone();
    let call_site = s.row.selected_port.site.clone();
    let sink_stop = stop_of(&s.row, true);
    let base = max_frame(r);
    let shift = |inner: u32| -> u32 {
        match frame {
            Some(_) => base + 1 + inner,
            None => {
                if inner == 0 {
                    0
                } else {
                    base + inner
                }
            }
        }
    };
    let mut transfers = r.row.transfers.clone();
    let mut step_frames = r.step_frames.clone();
    transfers.push(ValueTransferStep {
        tag: ValueTransferTag::ReturnResult,
        site: call_site.clone(),
        path: Vec::new(),
    });
    step_frames.push(match frame {
        Some(_) => base + 1,
        None => 0,
    });
    transfers.extend(s.row.transfers.iter().cloned());
    step_frames.extend(s.step_frames.iter().map(|inner| shift(*inner)));
    row.transfers = transfers;
    row.sink = s.row.sink.clone();
    row.transfers_truncated = r.row.transfers_truncated || s.row.transfers_truncated;
    let mut opens = r.row.open.clone();
    let mut open_frames = r.open_frames.clone();
    opens.extend(s.row.open.iter().cloned());
    open_frames.extend(s.open_frames.iter().map(|inner| shift(*inner)));
    let at_call = || FrontierAt::site_or_file(call_site.as_ref(), &s.row.procedure.file);
    for (kind, detail) in extra {
        opens.push(frontier_at(*kind, detail.clone(), at_call()));
        open_frames.push(match frame {
            Some(_) => base + 1,
            None => 0,
        });
    }
    let folded = !s.row.alternatives.is_empty() || !s.row.collapsed_branches.is_empty();
    if folded {
        opens.push(frontier_at(
            GuardedPathOpenKind::SemanticGap,
            "route_fold_across_calls: a decision folded in the continuing row is not merged with the guards of the row it continues".to_owned(),
            at_call(),
        ));
        open_frames.push(match frame {
            Some(_) => base + 1,
            None => 0,
        });
    }
    let mut loops = r.row.loops.clone();
    let mut loop_frames = r.loop_frames.clone();
    if frame.is_some() {
        if !s.row.loops.is_empty() {
            opens.push(frontier_at(
                GuardedPathOpenKind::SemanticGap,
                "route_fold_across_calls: loop summaries of the continuing row are not attributed across calls".to_owned(),
                at_call(),
            ));
            open_frames.push(base + 1);
        }
    } else {
        for (summary, inner) in s.row.loops.iter().zip(&s.loop_frames) {
            if !loops.contains(summary) {
                loops.push(summary.clone());
                loop_frames.push(shift(*inner));
            }
        }
    }
    row.loops = loops;
    row.open = opens;
    // Guards of another invocation get frames of their own; guards of this one
    // stay in it, and a repeat of one the row already holds is not added again.
    let mut guards = r.row.guards.clone();
    let mut guard_frames = r.guard_frames.clone();
    for (guard, inner) in s.row.guards.iter().zip(&s.guard_frames) {
        if frame.is_some() {
            guards.push(guard.clone());
            guard_frames.push(base + 1 + inner);
        } else if *inner > 0 {
            guards.push(guard.clone());
            guard_frames.push(base + inner);
        } else {
            let held = guards.iter().zip(&guard_frames).any(|(held, held_frame)| {
                *held_frame == 0
                    && (&held.file, held.range, held.kind, held.polarity)
                        == (&guard.file, guard.range, guard.kind, guard.polarity)
            });
            if !held {
                guards.push(guard.clone());
                guard_frames.push(0);
            }
        }
    }
    row.guards = guards;
    // A decision folded in the continuing row has no shared guard list to index:
    // it is not merged, so the routes it stands for are not counted either.
    row.route_count = if folded {
        r.row.route_count
    } else {
        r.row.route_count.saturating_mul(s.row.route_count.max(1))
    };
    if s.row.feasibility != GuardedPathFeasibility::ConstantProven {
        row.feasibility = GuardedPathFeasibility::RepresentedCfgPath;
    }
    row.proof = if r.row.proof == ValueTransferProof::OpenPrefix
        || s.row.proof == ValueTransferProof::OpenPrefix
    {
        ValueTransferProof::OpenPrefix
    } else {
        ValueTransferProof::Closed
    };
    let r_crossings = crossing_steps(&r.row.transfers);
    let mut frames: Vec<GuardedPathCallFrame> = Vec::new();
    let mut frame_crossings: Vec<u32> = Vec::new();
    let mut frame_callers: Vec<bool> = Vec::new();
    let split = |draft: &Draft| match draft.frame_callers.iter().position(|caller| !caller) {
        Some(outgoing) => outgoing,
        None => draft.frame_callers.len(),
    };
    let (r_caller, s_caller) = (split(r), split(s));
    if let Some(frame) = frame {
        // Caller frames outermost first: the continuation's own caller frames
        // (already outermost first), then this crossing, then any caller
        // frames the returning row carried; outgoing frames of the returning
        // row and of the continuation follow in crossing order.
        frames.extend(s.row.call_frames[..s_caller].iter().cloned());
        frame_crossings.extend(
            s.frame_crossings[..s_caller]
                .iter()
                .map(|crossing| crossing + r_crossings + 1),
        );
        frame_callers.extend(s.frame_callers[..s_caller].iter().copied());
        frames.push(frame.clone());
        frame_crossings.push(r_crossings + 1);
        frame_callers.push(true);
        frames.extend(r.row.call_frames[..r_caller].iter().cloned());
        frame_crossings.extend(r.frame_crossings[..r_caller].iter().copied());
        frame_callers.extend(r.frame_callers[..r_caller].iter().copied());
        frames.extend(r.row.call_frames[r_caller..].iter().cloned());
        frame_crossings.extend(r.frame_crossings[r_caller..].iter().copied());
        frame_callers.extend(r.frame_callers[r_caller..].iter().copied());
        frames.extend(s.row.call_frames[s_caller..].iter().cloned());
        frame_crossings.extend(
            s.frame_crossings[s_caller..]
                .iter()
                .map(|crossing| crossing + r_crossings + 1),
        );
        frame_callers.extend(s.frame_callers[s_caller..].iter().copied());
    } else {
        // Continuation in the same invocation: caller frames outermost
        // first (the continuation's, which trace this procedure's return
        // into its callers, are outermost), then outgoing frames of the
        // returning row and of the continuation in crossing order. The
        // continuation's caller frames precede the returning row's
        // outgoing frame into the callee whose return it continues.
        frames.extend(s.row.call_frames[..s_caller].iter().cloned());
        frame_crossings.extend(
            s.frame_crossings[..s_caller]
                .iter()
                .map(|crossing| crossing + r_crossings + 1),
        );
        frame_callers.extend(s.frame_callers[..s_caller].iter().copied());
        frames.extend(r.row.call_frames[..r_caller].iter().cloned());
        frame_crossings.extend(r.frame_crossings[..r_caller].iter().copied());
        frame_callers.extend(r.frame_callers[..r_caller].iter().copied());
        frames.extend(r.row.call_frames[r_caller..].iter().cloned());
        frame_crossings.extend(r.frame_crossings[r_caller..].iter().copied());
        frame_callers.extend(r.frame_callers[r_caller..].iter().copied());
        frames.extend(s.row.call_frames[s_caller..].iter().cloned());
        frame_crossings.extend(
            s.frame_crossings[s_caller..]
                .iter()
                .map(|crossing| crossing + r_crossings + 1),
        );
        frame_callers.extend(s.frame_callers[s_caller..].iter().copied());
    }
    for (position, call_frame) in frames.iter_mut().enumerate() {
        call_frame.depth = (position + 1).min(u8::MAX as usize) as u8;
    }
    row.call_frames = frames;
    let mut key = r.key.clone();
    key.extend_from_slice(piece);
    key.extend_from_slice(&s.key);
    let mut draft = Draft {
        key,
        row,
        location: r.location.clone(),
        enter: None,
        guard_frames,
        step_frames,
        loop_frames,
        open_frames,
        charged: 0,
        reserved: false,
        returns: false,
        frame_crossings,
        frame_callers,
    };
    finish_row(
        &mut draft,
        Origin::Composed {
            caller: &r.row.transfer_id,
            callee: &s.row.transfer_id,
        },
        sink_stop,
        None,
    );
    draft
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_rql_api::structural::results::value_transfer_fixture;

    fn stops_with(cuts: &[Cut]) -> Stops {
        let mut stops = Stops::default();
        for cut in cuts {
            stops.add(*cut, "callee");
        }
        stops
    }

    // Budget and content never consume each other, whichever set is merged
    // first; a cancellation anywhere dominates with no frontier at all.
    #[test]
    fn stops_merge_commutatively_and_cancellation_dominates() {
        let (budget, content) = (stops_with(&[Cut::Work]), stops_with(&[Cut::Content]));
        for merged in [
            budget.clone().merged(content.clone()),
            content.merged(budget),
        ] {
            assert!(!merged.cancelled, "{merged:?}");
            assert!(merged.budget.contains(&Cut::Work.label()), "{merged:?}");
            assert!(merged.content.contains("callee"), "{merged:?}");
            let kinds: Vec<_> = merged
                .frontiers()
                .into_iter()
                .map(|(kind, _)| kind)
                .collect();
            assert_eq!(
                kinds,
                [
                    GuardedPathOpenKind::BudgetExceeded,
                    GuardedPathOpenKind::SemanticGap
                ],
                "{kinds:?}"
            );
        }
        let merged = stops_with(&[Cut::Allowance])
            .merged(stops_with(&[Cut::Retention]))
            .merged(stops_with(&[Cut::Content]));
        assert_eq!(merged.budget.len(), 2, "{merged:?}");
        assert_eq!(merged.content.len(), 1, "{merged:?}");
        for other in [
            stops_with(&[]),
            stops_with(&[Cut::Work]),
            stops_with(&[Cut::Content]),
        ] {
            let cancelled = stops_with(&[Cut::Cancelled]);
            for merged in [
                cancelled.clone().merged(other.clone()),
                other.merged(cancelled),
            ] {
                assert!(merged.cancelled, "{merged:?}");
                assert!(merged.frontiers().is_empty(), "{merged:?}");
            }
        }
    }

    // Two targets of one call stop for their own reason: each row's identity
    // names its target instead of cloning the caller's.
    #[test]
    fn stopped_targets_of_one_call_are_distinct_rows() {
        let row = value_transfer_fixture();
        let step_frames = vec![0; row.transfers.len()];
        let draft = Draft {
            key: vec![1, 2],
            row,
            location: None,
            enter: None,
            guard_frames: Vec::new(),
            step_frames,
            loop_frames: Vec::new(),
            open_frames: Vec::new(),
            charged: 1024,
            reserved: true,
            returns: false,
            frame_crossings: Vec::new(),
            frame_callers: Vec::new(),
        };
        let stop = [(
            GuardedPathOpenKind::RecursionCycle,
            "recur: recurrence".to_owned(),
        )];
        let first = stopped(
            draft.clone(),
            Some(ValueTransferEndpointKind::Recurrence),
            &stop,
            true,
            Some("callee-a"),
        );
        let second = stopped(
            draft,
            Some(ValueTransferEndpointKind::Recurrence),
            &stop,
            true,
            Some("callee-b"),
        );
        assert_ne!(first.row.transfer_id, second.row.transfer_id);
        assert!(!first.row.complete && !second.row.complete);
        assert_eq!(first.row.sink.kind, ValueTransferEndpointKind::Recurrence);
        assert!(first.row.sink.open_index.is_some());
    }

    // A caller gap and a callee gap with the same text are two frontiers, and an
    // endpoint that stopped at the callee's must not be re-pointed at the caller's.
    #[test]
    fn endpoint_index_follows_location_of_a_same_text_gap() {
        let gap = |file: &str, line: usize| GuardedPathOpenFrontier {
            kind: GuardedPathOpenKind::SemanticGap,
            file: Some(file.to_owned()),
            range: Some(CodeQueryRange {
                start_line: line,
                start_column: 1,
                end_line: line,
                end_column: 2,
            }),
            detail: "semantic_gap: same text".to_owned(),
        };
        let open = vec![gap("caller.rs", 3), gap("callee.rs", 9)];
        assert_eq!(index_in(&open, &gap("callee.rs", 9)), Some(1));
        assert_eq!(index_in(&open, &gap("caller.rs", 3)), Some(0));
        assert_eq!(index_in(&open, &gap("callee.rs", 8)), None);
    }

    fn rust_fn_open_reason(source: &str) -> Option<String> {
        use brokk_bifrost_core::analyzer::model::{Language, ProjectFile};
        let file = ProjectFile::new(std::env::temp_dir(), "src/lib.rs");
        let tree = crate::analyzer::usages::get_definition::parse_tree_for_language(
            &file,
            Language::Rust,
            source,
        )
        .expect("the snippet parses");
        let item = tree.root_node().named_child(0).expect("one item");
        rust_function_open_reason(item, source)
    }

    // A private Rust function can be exported past the workspace (`extern`
    // ABI, `#[unsafe(no_mangle)]`, ...) with no Rust caller to enumerate, so
    // its signature keeps discovery open; inert attributes do not.
    #[test]
    fn exported_rust_signature_keeps_discovery_open() {
        for source in [
            "#[unsafe(no_mangle)] extern \"C\" fn f(x: i32) -> i32 { x }",
            "#[unsafe(no_mangle)] fn f(x: i32) -> i32 { x }",
            "extern \"C\" fn f(x: i32) -> i32 { x }",
            "#[panic_handler] fn f() -> ! { loop {} }",
            "#[export_name = \"f\"] fn f(x: i32) -> i32 { x }",
            "#[cfg_attr(feature = \"x\", inline)] fn f(x: i32) -> i32 { x }",
            "#[foo::bar] fn f(x: i32) -> i32 { x }",
        ] {
            assert!(
                rust_fn_open_reason(source).is_some(),
                "closed over an exported signature: {source}"
            );
        }
        for source in [
            "fn f(x: i32) -> i32 { x }",
            "#[inline] fn f(x: i32) -> i32 { x }",
            "#[must_use] fn f(x: i32) -> i32 { x }",
            "#[inline] #[cfg(feature = \"x\")] #[allow(dead_code)] fn f(x: i32) -> i32 { x }",
        ] {
            assert_eq!(
                rust_fn_open_reason(source),
                None,
                "open over an inert signature: {source}"
            );
        }
    }

    // Two call sites that stop the same return are two rows: distinct
    // identities, each frontier located at its own call.
    #[test]
    fn caller_site_stops_are_distinct_rows_at_their_calls() {
        let row = value_transfer_fixture();
        let draft = Draft {
            key: vec![1, 2],
            row,
            location: None,
            enter: None,
            guard_frames: Vec::new(),
            step_frames: vec![0],
            loop_frames: Vec::new(),
            open_frames: Vec::new(),
            charged: 1024,
            reserved: true,
            returns: false,
            frame_crossings: Vec::new(),
            frame_callers: Vec::new(),
        };
        let site = |line: usize, id: &str| GuardedPathSiteRef {
            file: "caller.rs".to_owned(),
            range: Some(CodeQueryRange {
                start_line: line,
                start_column: 1,
                end_line: line,
                end_column: 9,
            }),
            call_site_id: Some(id.to_owned()),
            ast_id: None,
            snippet: None,
        };
        let stop = [(
            GuardedPathOpenKind::RecursionCycle,
            "seed: recurrence".to_owned(),
        )];
        let first_site = site(3, "call-a");
        let second_site = site(7, "call-b");
        let first = stopped_at_caller_site(
            draft.clone(),
            Some(ValueTransferEndpointKind::Recurrence),
            &stop,
            FrontierAt::site(&first_site),
            "caller.rs|a",
        );
        let second = stopped_at_caller_site(
            draft,
            Some(ValueTransferEndpointKind::Recurrence),
            &stop,
            FrontierAt::site(&second_site),
            "caller.rs|b",
        );
        assert_ne!(first.row.transfer_id, second.row.transfer_id);
        for (row, site) in [(&first.row, &first_site), (&second.row, &second_site)] {
            assert_eq!(row.sink.kind, ValueTransferEndpointKind::Recurrence);
            assert!(row.sink.open_index.is_some(), "{row:?}");
            let frontier = &row.open[row.sink.open_index.unwrap() as usize];
            assert_eq!(frontier.file.as_deref(), Some("caller.rs"), "{row:?}");
            assert_eq!(frontier.range, site.range, "{row:?}");
        }
    }

    // The cap can drop the outer frame (listed first, crossed last) and keep
    // the inner one: the survivor's depth is its new 1-based position.
    #[test]
    fn finish_row_renumbers_frames_kept_after_the_cap() {
        let mut row = value_transfer_fixture();
        let frame = |depth: u8, line: usize| GuardedPathCallFrame {
            depth,
            call_site: GuardedPathSiteRef {
                file: "caller.rs".to_owned(),
                range: Some(CodeQueryRange {
                    start_line: line,
                    start_column: 1,
                    end_line: line,
                    end_column: 9,
                }),
                call_site_id: None,
                ast_id: None,
                snippet: None,
            },
            callee: GuardedPathProcedureRef {
                file: "callee.rs".to_owned(),
                name: "seed".to_owned(),
                range: None,
                declaration_id: None,
                procedure_id: None,
            },
            bindings: Vec::new(),
            async_mode: GuardedPathAsyncMode::Sync,
        };
        row.call_frames = vec![frame(1, 3), frame(2, 7)];
        row.transfers = vec![ValueTransferStep {
            tag: ValueTransferTag::ReturnResult,
            site: None,
            path: Vec::new(),
        }];
        let mut draft = Draft {
            key: vec![1],
            row,
            location: None,
            enter: None,
            guard_frames: Vec::new(),
            step_frames: vec![0],
            loop_frames: Vec::new(),
            open_frames: Vec::new(),
            charged: 0,
            reserved: false,
            returns: false,
            // Outer frame crossed second, inner frame crossed first.
            frame_crossings: vec![2, 1],
            frame_callers: vec![true, true],
        };
        finish_row(&mut draft, Origin::Stopped("previous"), None, None);
        assert_eq!(
            draft.row.call_frames.len(),
            1,
            "{:?}",
            draft.row.call_frames
        );
        assert_eq!(draft.row.call_frames[0].depth, 1);
        assert_eq!(
            draft.row.call_frames[0]
                .call_site
                .range
                .map(|range| range.start_line),
            Some(7)
        );
    }
}
