//! Value-transfer projection of the guarded-paths local walk.
//!
//! A row is one maximal origin of one operand at a port of a Rust procedure
//! (what it returns, passes to a call, writes, or receives), with the ordered
//! transfers the payload walk crossed to reach it along one represented
//! route. This module answers the upstream direction at every port; the
//! downstream modules (`value_transfers_downstream` and its interprocedural
//! walk) answer the other direction, entering callees and following a
//! returned value into proven callers.

use super::exit_run::{ExitRun, exit_seed, with_exit_summary};
use super::payload::{ExitPayload, InputPort, TRANSFER_CAP};
use super::state_effects::{list_heap, site_heap, step_heap};
use super::summary::{ProcedureOpen, ProcedureSummary};
use super::traverse::{PathParts, push_open};
use super::*;
use crate::analyzer::semantic::LengthDelimitedDigest;
use brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant;
use brokk_bifrost_rql_api::structural::results::{
    ContractErrorOriginKind, ContractOperand, ContractOperandFlow, ContractOperandLeaf,
    ContractOperandOpenReason, ContractOperandProjection, ContractPlace, ContractPort,
    ValueTransferEndpoint, ValueTransferEndpointKind, ValueTransferProof,
    ValueTransferSelectedPort, ValueTransferSelectedPortKind, ValueTransferStep, ValueTransferTag,
};

/// The most transfers a row keeps across its constructor chain.
pub(super) const ROW_TRANSFER_CAP: usize = 2 * TRANSFER_CAP;

#[derive(Clone)]
pub(super) struct TransferDraft {
    pub(super) sort_key: Vec<u32>,
    pub(super) row: CodeQueryValueTransfer,
    pub(super) location: Option<(ProjectFile, std::ops::Range<usize>)>,
    /// The cap that cut this row's chain, when one did.
    pub(super) cut_cap: Option<usize>,
    /// The call whose result is this row's origin and that the remaining depth
    /// lets the walk enter.
    pub(super) enter: Option<crate::analyzer::semantic::CallSiteId>,
    /// For an argument row, its call and the actual: `None` is the receiver.
    pub(super) actual_of: Option<(crate::analyzer::semantic::CallSiteId, Option<u32>)>,
    /// For an input row the remaining depth lets the walk take to its callers:
    /// the formal's ordinal, `None` for the receiver.
    pub(super) callers_of: Option<Option<u32>>,
    /// The route to the event may not write, borrow, capture or call into state
    /// (so a field of a formal read at it is the formal's value at entry).
    pub(super) route_quiet: bool,
    /// The call frame of each guard of the row, parallel to `row.guards`: the
    /// seed's own frame is 0 and each entered invocation has its own. Guards
    /// are compared and merged only within a frame. Not on the wire.
    pub(super) guard_frames: Vec<u32>,
    /// The resident bytes the walk's account holds for this row, which is how
    /// many a row that is dropped gives back; 0 until the row is charged.
    pub(super) charged: usize,
}

/// Why a procedure's summary could not be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SummaryCause {
    Budget,
    /// The query's own cancellation: it has no row-level frontier, and the walk
    /// returns no rows.
    Cancelled,
    Content,
}

/// Why a row set is not every row there is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cut {
    /// The row cap stopped the collection.
    RowCap,
    /// The allowance for rows composed in between ran out.
    Allowance,
    /// The resident budget refused a row.
    Retention,
    /// Actuals were traced too deep inside one another.
    ActualBound,
    /// The procedure's own summary could not be made, for the cause it reports.
    Summary(SummaryCause),
    /// The walk built as many nested summaries as it may.
    Summaries,
}

impl Cut {
    pub(super) const ALL: [Cut; 8] = [
        Cut::RowCap,
        Cut::Allowance,
        Cut::Retention,
        Cut::ActualBound,
        Cut::Summary(SummaryCause::Budget),
        Cut::Summary(SummaryCause::Cancelled),
        Cut::Summary(SummaryCause::Content),
        Cut::Summaries,
    ];

    /// The cut for a summary that could not be made for `cause`: a budget
    /// stop, a cancellation or a content failure, never conflated.
    pub(super) fn summary(cause: Incompleteness) -> Self {
        Self::Summary(match cause {
            Incompleteness::Content => SummaryCause::Content,
            Incompleteness::Operational(DiagnosticExecutionCause::Cancelled) => {
                SummaryCause::Cancelled
            }
            Incompleteness::ConfiguredCap | Incompleteness::Operational(_) => SummaryCause::Budget,
        })
    }

    /// Whether the query was cancelled: the walk returns no row for it.
    pub(super) fn is_cancellation(self) -> bool {
        self == Self::Summary(SummaryCause::Cancelled)
    }

    fn label(self) -> &'static str {
        match self {
            Self::RowCap => "at the row cap",
            Self::Allowance => "at the intermediate row allowance",
            Self::Retention => "by the resident budget",
            Self::ActualBound => "at the bound of actuals traced inside one another",
            Self::Summary(_) => "because a procedure's summary could not be made",
            Self::Summaries => "at the cap of nested summaries",
        }
    }

    /// The frontier every row composed from a cut set carries.
    pub(super) fn open(self) -> (GuardedPathOpenKind, String) {
        let kind = match self {
            Self::RowCap
            | Self::Allowance
            | Self::Retention
            | Self::ActualBound
            | Self::Summaries
            | Self::Summary(SummaryCause::Budget) => GuardedPathOpenKind::BudgetExceeded,
            Self::Summary(SummaryCause::Content) => GuardedPathOpenKind::SemanticGap,
            // No row carries a cancellation: the wire has no such frontier.
            Self::Summary(SummaryCause::Cancelled) => {
                panic!("a cancellation is never a row frontier")
            }
        };
        (
            kind,
            format!(
                "a row set was cut {}; the rows composed from it are incomplete",
                self.label()
            ),
        )
    }

    /// The one operational budget stop for a cut.
    pub(super) fn report(
        self,
        report: &mut super::interproc::Report<'_>,
        procedure: &SemanticProcedureValue,
    ) {
        report.budget(
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            budget_prose!(
                "value-transfers cut a row set {}; the rows composed from it are incomplete",
                self.label()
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
}

/// Where a frontier is. A range always comes with the file of the site it is
/// in: a frontier is built here from a site, an event, or an existing frontier,
/// never from a range and a file chosen apart.
#[derive(Clone, Debug)]
pub(super) struct FrontierAt {
    file: Option<String>,
    range: Option<CodeQueryRange>,
}

impl FrontierAt {
    /// No place: no file and no range.
    pub(super) fn nowhere() -> Self {
        Self {
            file: None,
            range: None,
        }
    }

    /// A procedure's file, without a range.
    pub(super) fn file(file: &str) -> Self {
        Self {
            file: Some(file.to_owned()),
            range: None,
        }
    }

    /// A site: its own file and range.
    pub(super) fn site(site: &GuardedPathSiteRef) -> Self {
        Self {
            file: Some(site.file.clone()),
            range: site.range,
        }
    }

    /// A site when there is one, else the procedure's file without a range.
    pub(super) fn site_or_file(site: Option<&GuardedPathSiteRef>, procedure_file: &str) -> Self {
        site.map_or_else(|| Self::file(procedure_file), Self::site)
    }

    /// An event's own file and range.
    pub(super) fn event(event: &GuardedPathEvent) -> Self {
        Self {
            file: event.file.clone(),
            range: event.range,
        }
    }

    /// Where an existing frontier already is.
    pub(super) fn of(frontier: &GuardedPathOpenFrontier) -> Self {
        Self {
            file: frontier.file.clone(),
            range: frontier.range,
        }
    }

    /// A range recorded for a procedure in that procedure's own file (the
    /// procedure-level gaps are located in the procedure they belong to).
    pub(super) fn in_procedure(file: &str, range: Option<CodeQueryRange>) -> Self {
        Self {
            file: Some(file.to_owned()),
            range,
        }
    }
}

/// The frontier of `kind` and `detail` at `at`.
pub(super) fn frontier_at(
    kind: GuardedPathOpenKind,
    detail: String,
    at: FrontierAt,
) -> GuardedPathOpenFrontier {
    GuardedPathOpenFrontier {
        kind,
        file: at.file.map(|path| path.replace('\\', "/")),
        range: at.range,
        detail,
    }
}

/// Add a frontier at `at` in canonical order; the one way a value-transfer
/// frontier with a range is made.
pub(super) fn push_open_at(
    open: &mut Vec<GuardedPathOpenFrontier>,
    kind: GuardedPathOpenKind,
    detail: String,
    at: FrontierAt,
) -> GuardedPathOpenFrontier {
    let frontier = frontier_at(kind, detail, at);
    push_open(
        open,
        frontier.kind,
        frontier.detail.clone(),
        frontier.file.clone(),
        frontier.range,
    );
    frontier
}

/// What a charged row may grow by when the cut frontiers are attached after it
/// was charged: two distinct ones at most (the one that stopped composition while
/// expanding, and the one every row says on the way out), so the two largest cut
/// texts, each with the row's own file path. The row is charged this much beyond
/// its own bytes, so attaching them stays inside its charge.
pub(super) fn cut_frontier_reserve(file: &str) -> usize {
    static TWO_LARGEST_DETAILS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let details = *TWO_LARGEST_DETAILS.get_or_init(|| {
        let mut lengths: Vec<usize> = Cut::ALL
            .iter()
            .filter(|cut| !cut.is_cancellation())
            .map(|cut| cut.open().1.len())
            .collect();
        lengths.sort_unstable_by(|left, right| right.cmp(left));
        lengths.iter().take(2).sum()
    });
    super::summary::frontier_bytes(0, Some(file.len())) * 2 + details
}

/// The bytes the walk's account holds for a row: its own and its cut reserve.
pub(super) fn held_bytes(row: &CodeQueryValueTransfer) -> usize {
    row_bytes(row) + cut_frontier_reserve(&row.procedure.file)
}

/// The rows a producer made, and the cut when it dropped any: every producer of
/// rows returns this, so a drop cannot go unmarked.
#[derive(Default)]
pub(super) struct RowSet {
    /// Private: a row enters only through `keep`, which takes a row that is
    /// already charged, or through the walk's `admit`, which charges a new one.
    rows: Vec<TransferDraft>,
    pub(super) cut: Option<Cut>,
    /// The normal returns that write no operand, which have no row: falling off
    /// the end of a unit body and a bare `return;`.
    pub(super) unit_returns: usize,
    /// The procedure-level incompleteness `finalize_row` puts on every row, kept
    /// on the set too: a set with none of it is the only one whose routes are
    /// known to be all the routes there are.
    pub(super) procedure_open: Vec<(GuardedPathOpenKind, String)>,
}

impl RowSet {
    /// No row, and the cut that says why.
    pub(super) fn cut(cut: Cut) -> Self {
        Self {
            cut: Some(cut),
            ..Self::default()
        }
    }

    /// Keep a draft that is already charged, as it is or with only frontiers
    /// added: the same row, never a second one made from it.
    pub(super) fn keep(&mut self, draft: TransferDraft) {
        assert!(draft.charged > 0, "a kept row is charged");
        self.rows.push(draft);
    }

    /// Move in the rows of a set that was admitted whole, each with its charge.
    pub(super) fn absorb(&mut self, other: RowSet) {
        self.cut = self.cut.or(other.cut);
        self.rows.extend(other.rows);
    }

    pub(super) fn rows(&self) -> &[TransferDraft] {
        &self.rows
    }

    pub(super) fn into_rows(self) -> Vec<TransferDraft> {
        self.rows
    }

    /// What the walk's account holds for the rows of this set.
    pub(super) fn charged_bytes(&self) -> usize {
        self.rows.iter().map(|row| row.charged).sum()
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// The charge of the producer's own account is gone with it: the rows are
    /// uncharged until the walk's account takes them.
    fn release(&mut self) {
        for row in &mut self.rows {
            row.charged = 0;
        }
    }

    /// Charge every uncharged row to the walk's account in one required
    /// admission. `false` when it is refused, and then nothing is charged.
    pub(super) fn charge_uncharged(&mut self, charge: impl FnOnce(usize) -> bool) -> bool {
        let bytes: usize = self
            .rows
            .iter()
            .filter(|row| row.charged == 0)
            .map(|row| held_bytes(&row.row))
            .sum();
        if !charge(bytes) {
            return false;
        }
        for row in self.rows.iter_mut().filter(|row| row.charged == 0) {
            row.charged = held_bytes(&row.row);
        }
        true
    }
}

/// Whether adding one more row to `held` rows is refused by `cap`. Holding
/// exactly `cap` rows is not a cut: only the refused attempt to add the next is,
/// and it is marked on `slot`. Every row cap goes through here.
pub(super) fn refused_past_cap(held: usize, cap: usize, cut: Cut, slot: &mut Option<Cut>) -> bool {
    if held < cap {
        return false;
    }
    slot.get_or_insert(cut);
    true
}

/// What an interprocedural walk needs beyond one procedure's summary.
pub(super) struct Ambient<'a> {
    pub(super) analyzer: &'a dyn IAnalyzer,
    pub(super) token: QueryToken<'a>,
    pub(super) cancel: &'a CancellationToken,
    pub(super) language: &'static str,
    pub(super) limits: CodeQueryExecutionLimits,
}

impl BudgetTailRow for TransferDraft {
    /// A chain cut at the cap has its own operational budget diagnostic, so
    /// its open is not also reported as content.
    fn opens(&self) -> impl Iterator<Item = &GuardedPathOpenFrontier> {
        let cap_open = self
            .row
            .transfers_truncated
            .then_some(self.row.source.open_index)
            .flatten();
        self.row
            .open
            .iter()
            .enumerate()
            .filter(move |(index, open)| {
                // A budget stop is its own operational diagnostic, never also
                // a content gap.
                Some(*index as u32) != cap_open && open.kind != GuardedPathOpenKind::BudgetExceeded
            })
            .map(|(_, open)| open)
    }
    fn complete(&self) -> bool {
        self.row.complete
    }
}

/// Both directions execute at every port.
fn combination_implemented(direction: ValueTransferDirection, _port: ValueTransferPort) -> bool {
    matches!(
        direction,
        ValueTransferDirection::Upstream | ValueTransferDirection::Downstream
    )
}

/// Report, once per step execution and whether or not it has seeds, that the
/// combination returns no rows. A combination that is not implemented must
/// never read as a complete empty answer.
pub(in crate::structural::search) fn diagnose_unimplemented_combination(
    direction: ValueTransferDirection,
    port: ValueTransferPort,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
) {
    if !combination_implemented(direction, port) {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                "workspace",
                brokk_bifrost_core::bounded_prose!(
                    "value-transfers: UnimplementedCombination: direction {} port {} is not implemented in this slice; no rows are returned",
                    direction.label(),
                    port.label()
                ),
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::structural::search) fn execute_value_transfers(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    seed: &PipelineValue,
    direction: ValueTransferDirection,
    port: ValueTransferPort,
    depth: u8,
) -> Vec<PipelineValue> {
    let Some((language, procedure)) = exit_seed(seed, "value-transfers", diagnostics, sink) else {
        return Vec::new();
    };
    // The step reports an unimplemented combination once, whatever its seeds.
    if !combination_implemented(direction, port) {
        return Vec::new();
    }
    if direction == ValueTransferDirection::Downstream {
        return super::value_transfers_downstream::with_port_summary(
            analyzer,
            token,
            semantic,
            cancellation,
            diagnostics,
            sink,
            language,
            procedure,
            budget,
            limits,
            depth,
            port,
        );
    }
    let wanted = wanted_events(port);
    let uncancelled = CancellationToken::new();
    let ambient = Ambient {
        analyzer,
        token,
        cancel: cancellation.unwrap_or(&uncancelled),
        language,
        limits,
    };
    with_exit_summary(
        analyzer,
        token,
        semantic,
        cancellation,
        diagnostics,
        sink,
        language,
        "value-transfers",
        procedure,
        &wanted,
        false,
        Some(port),
        None,
        |_| Vec::new(),
        |run| project_transfers(run, &ambient, procedure, budget, depth, port),
    )
}

/// The event kind each port's operands belong to; an input port has none.
fn wanted_events(port: ValueTransferPort) -> impl Fn(GuardedPathEventKind) -> bool {
    move |kind| match port {
        ValueTransferPort::Return => kind == GuardedPathEventKind::Return,
        ValueTransferPort::Argument => kind == GuardedPathEventKind::Call,
        ValueTransferPort::Write => kind == GuardedPathEventKind::Write,
        ValueTransferPort::Input => false,
    }
}

/// The rows of `procedure`'s `port` at `depth` before any callee is entered,
/// for a procedure the walk reached through a call: its own summary, analyzed
/// and released here.
#[allow(clippy::too_many_arguments)]
pub(super) fn callee_drafts(
    ambient: &Ambient<'_>,
    semantic: &mut SemanticQueryContext<'_>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    procedure: &SemanticProcedureValue,
    port: ValueTransferPort,
    depth: u8,
    row_cap: usize,
    select: Option<Selected>,
) -> RowSet {
    let wanted = wanted_events(port);
    let pinned = match select {
        Some(Selected::Actual((call, _))) => Some([call]),
        Some(Selected::Input(_)) | None => None,
    };
    let mut set = with_exit_summary(
        ambient.analyzer,
        ambient.token,
        Some(semantic),
        Some(ambient.cancel),
        diagnostics,
        sink,
        ambient.language,
        "value-transfers",
        procedure,
        &wanted,
        false,
        Some(port),
        // Tracing one actual reads that call's event alone: the other calls of
        // the caller are not enumerated. The argument port wants only call
        // events, so the pin removes no event the actual needs.
        pinned.as_ref().map(|call| call.as_slice()),
        // A summary that could not be made leaves every route of the procedure
        // unknown: a cut, not an absence of rows.
        |cause| RowSet::cut(Cut::summary(cause)),
        |run| {
            let ExitRun {
                report,
                engine,
                summary,
                path,
                ..
            } = run;
            #[cfg(test)]
            if CANCEL_IN_SUMMARY_OF.with(|name| {
                name.borrow().as_deref()
                    == Some(super::interproc::procedure_name(&procedure.handle))
            }) {
                ambient.cancel.cancel();
            }
            // A summary an interruption cut short has missing routes, not
            // absent ones: none of its rows is an answer.
            if let Some(cause) = interruption(engine.truncation, ambient.cancel) {
                return RowSet::cut(Cut::summary(cause));
            }
            build_drafts(
                report, engine, summary, &path, procedure, row_cap, depth, port, select,
            )
        },
    );
    // What the summary's own account charged for the rows went with it.
    set.release();
    set
}

#[cfg(test)]
thread_local! {
    /// Test hook: the name of the one procedure whose summary the query is
    /// cancelled in, after the summary was made and before its rows are read.
    pub(super) static CANCEL_IN_SUMMARY_OF: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Why a summary's detail was cut short, when it was: a cancellation or a
/// budget refusal, each with its own cause. No wildcard: a new truncation must
/// be decided here.
fn interruption(truncation: Truncation, cancel: &CancellationToken) -> Option<Incompleteness> {
    match truncation {
        Truncation::Cancelled => Some(Incompleteness::Operational(
            DiagnosticExecutionCause::Cancelled,
        )),
        Truncation::BudgetRefused => Some(Incompleteness::Operational(
            DiagnosticExecutionCause::Budget,
        )),
        Truncation::None => cancel.is_cancelled().then_some(Incompleteness::Operational(
            DiagnosticExecutionCause::Cancelled,
        )),
    }
}

/// The one finalization step of every row, whichever builder made it (an input
/// row, an event row at any depth): the procedure-level incompleteness set
/// becomes an open frontier of the row, and the row is incomplete. A frontier
/// pushed re-sorts the list, so the endpoints' open indices are found again.
pub(super) fn finalize_row(
    row: &mut CodeQueryValueTransfer,
    procedure_open: &[ProcedureOpen],
    path: &str,
) {
    if procedure_open.is_empty() {
        return;
    }
    let source = row
        .source
        .open_index
        .map(|index| row.open[index as usize].clone());
    let sink = row
        .sink
        .open_index
        .map(|index| row.open[index as usize].clone());
    for open in procedure_open {
        push_open_at(
            &mut row.open,
            open.kind,
            open.detail.clone(),
            FrontierAt::in_procedure(path, open.range),
        );
    }
    let index_of = |frontier: Option<GuardedPathOpenFrontier>| {
        frontier.map(|frontier| {
            row.open
                .iter()
                .position(|open| *open == frontier)
                .expect("a kept open is still in the list") as u32
        })
    };
    let (source_index, sink_index) = (index_of(source), index_of(sink));
    row.source.open_index = source_index;
    row.sink.open_index = sink_index;
    row.complete = false;
}

/// Finalize `draft`, charge it once and keep it, or report the refusal and
/// drop it whole.
#[allow(clippy::too_many_arguments)]
fn retain_row(
    rows: &mut RowSet,
    report: &mut super::interproc::Report<'_>,
    engine: &Engine<'_, '_, '_>,
    path: &str,
    procedure: &SemanticProcedureValue,
    procedure_open: &[ProcedureOpen],
    mut draft: TransferDraft,
) -> bool {
    finalize_row(&mut draft.row, procedure_open, path);
    let bytes = held_bytes(&draft.row);
    if !engine.charge(bytes) {
        report.budget(
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            budget_prose!("value-transfers could not retain a composed row"),
            exhausted_root(
                path.to_owned(),
                procedure.wire_id(),
                "guarded_paths/retained_bytes",
                0,
                0,
            ),
        );
        return false;
    }
    draft.charged = bytes;
    rows.keep(draft);
    true
}

/// The rows of one procedure's port at `depth`, before any callee is entered.
#[allow(clippy::too_many_arguments)]
fn build_drafts(
    report: &mut super::interproc::Report<'_>,
    engine: &Engine<'_, '_, '_>,
    summary: &ProcedureSummary,
    path: &str,
    procedure: &SemanticProcedureValue,
    row_cap: usize,
    depth: u8,
    port: ValueTransferPort,
    select: Option<Selected>,
) -> RowSet {
    let mut cut = None;
    let mut unit_returns = 0;
    let procedure_id = summary
        .reference
        .procedure_id
        .as_deref()
        .expect("a value-transfer seed has a procedure identity");
    let mut rows = RowSet::default();
    // The formals and the receiver are ports of the procedure itself: no route
    // reaches them and no event carries them.
    if port == ValueTransferPort::Input {
        for input in &summary.inputs {
            // Only the selected formal's row is built, so only it is expanded.
            if matches!(select, Some(Selected::Input(formal)) if input.formal != formal) {
                continue;
            }
            if refused_past_cap(rows.len(), row_cap, Cut::RowCap, &mut cut) {
                break;
            }
            let row = input_row(input, depth, &summary.reference);
            let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.v1");
            digest.push(procedure_id.as_bytes());
            digest.push(b"input");
            push_row_identity(&row, &mut digest);
            let mut row = row;
            row.transfer_id = digest.finish().to_string();
            let key = vec![input.formal.map_or(0, |ordinal| ordinal + 1)];
            let location = input
                .site
                .as_ref()
                .zip(input.span.clone())
                .map(|(_, span)| (procedure.file().clone(), span));
            let draft = TransferDraft {
                sort_key: key,
                row,
                location,
                cut_cap: None,
                enter: None,
                actual_of: None,
                callers_of: (depth > 0
                    && !input.pattern
                    && !input.cfg_dependent
                    && input.span.is_some())
                .then_some(input.formal),
                route_quiet: false,
                guard_frames: Vec::new(),
                charged: 0,
            };
            if !retain_row(
                &mut rows,
                report,
                engine,
                path,
                procedure,
                &summary.procedure_open,
                draft,
            ) {
                cut.get_or_insert(Cut::Retention);
            }
        }
    }
    let wanted_kind = match port {
        ValueTransferPort::Return => Some(GuardedPathEventKind::Return),
        ValueTransferPort::Argument => Some(GuardedPathEventKind::Call),
        ValueTransferPort::Write => Some(GuardedPathEventKind::Write),
        ValueTransferPort::Input => None,
    };
    'events: for facts in &summary.events {
        if Some(facts.kind) != wanted_kind {
            continue;
        }
        // Only the one call whose actual is traced: other calls do not count
        // toward the row cap.
        if matches!(select, Some(Selected::Actual((call, _))) if facts.call_site != Some(call)) {
            continue;
        }
        // A selected event the resident pool refused has no detail: its routes
        // are a cut, not an absence.
        let Some(detail) = &facts.detail else {
            cut.get_or_insert(Cut::Retention);
            continue;
        };
        // Falling off the end of a unit body returns no written operand. A body
        // end no path reaches has no part. A rejected non-unit fallthrough
        // also has no part, but leaves a gap in summary.procedure_open.
        if detail.record.exit_or_panic_origin.as_deref() == Some("fallthrough") {
            for parts in &detail.parts {
                if parts.anchor || parts.payload.is_none() {
                    cut.get_or_insert(Cut::Retention);
                } else {
                    unit_returns += 1;
                }
            }
            continue;
        }
        let point_id = detail
            .record
            .point_id
            .as_deref()
            .expect("a port event has a point identity");
        for parts in &detail.parts {
            // A budget fallback anchor stands for paths the resident pool
            // refused: it has no route, the summary reported the refusal, and
            // the routes it stands for are a cut.
            if parts.anchor {
                cut.get_or_insert(Cut::Retention);
                continue;
            }
            // The same for a payload the pool refused to retain.
            let Some(payload) = &parts.payload else {
                cut.get_or_insert(Cut::Retention);
                continue;
            };
            let exit = Exit {
                port,
                record: &detail.record,
                payload,
            };
            // The list-detail omitted aggregate is emitted once per row, as
            // guarded paths and contract cases do.
            let mut route_open = parts.open.clone();
            super::expand::finish_omitted_opens(
                &mut route_open,
                parts.omitted.clone(),
                parts.omitted_open.clone(),
            );
            let mut written = leaves(payload, port).peekable();
            // A bare `return;` writes no operand.
            if port == ValueTransferPort::Return && written.peek().is_none() {
                unit_returns += 1;
            }
            for leaf in written {
                let (mut row, cut_cap, port_span) =
                    exit.row(leaf, depth, &summary.reference, parts, route_open.clone());
                // A call result the remaining depth allows entering is an origin
                // the interprocedural pass replaces.
                let enter = (depth > 0
                    && row.source.kind == ValueTransferEndpointKind::UnknownReturn)
                    .then(|| match leaf {
                        Leaf::Operand(index) => {
                            payload.steps.get(index).and_then(|steps| steps.origin_call)
                        }
                        _ => None,
                    })
                    .flatten();
                let row_ordinal = row.selected_port.ordinal;
                let guard_count = row.guards.len();
                if matches!(select, Some(Selected::Actual((_, position))) if row_ordinal != position)
                {
                    continue;
                }
                if refused_past_cap(rows.len(), row_cap, Cut::RowCap, &mut cut) {
                    break 'events;
                }
                let mut digest =
                    LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.v1");
                digest.push(procedure_id.as_bytes());
                digest.push(point_id.as_bytes());
                digest.push(&u64::from(facts.index).to_le_bytes());
                engine.push_route_identity(&[], parts, &mut digest);
                digest.push(row.port.label().as_bytes());
                digest.push(&u64::from(leaf.ordinal()).to_le_bytes());
                push_row_identity(&row, &mut digest);
                row.transfer_id = digest.finish().to_string();
                let mut key = vec![facts.point, facts.index];
                key.extend_from_slice(parts.identity_key());
                key.push(leaf.ordinal());
                let draft = TransferDraft {
                    sort_key: key,
                    row,
                    // The evidence is where the selected port is, which for an
                    // argument or a destructuring binder is not the event.
                    location: detail
                        .location
                        .clone()
                        .map(|(file, span)| (file, port_span.unwrap_or(span))),
                    cut_cap,
                    enter,
                    actual_of: (port == ValueTransferPort::Argument)
                        .then(|| facts.call_site.map(|site| (site, row_ordinal)))
                        .flatten(),
                    callers_of: None,
                    route_quiet: parts
                        .effects
                        .as_ref()
                        .is_some_and(|effects| !effects.may_modify_state),
                    guard_frames: vec![0; guard_count],
                    charged: 0,
                };
                // One charge covers everything the row owns, so a refusal drops
                // the whole row and nothing else needs refunding.
                if !retain_row(
                    &mut rows,
                    report,
                    engine,
                    path,
                    procedure,
                    &summary.procedure_open,
                    draft,
                ) {
                    cut.get_or_insert(Cut::Retention);
                }
            }
        }
    }
    let procedure_open = summary
        .procedure_open
        .iter()
        .map(|open| (open.kind, open.detail.clone()))
        .collect();
    RowSet {
        cut,
        unit_returns,
        procedure_open,
        ..rows
    }
}

/// The one actual of one call a row set is cut to: the call, and the argument
/// position (`None` is the receiver).
pub(super) type ActualSelector = (crate::analyzer::semantic::CallSiteId, Option<u32>);

/// What a nested row set is cut to: the one actual of one call, or the one
/// formal or receiver (`None`) of an input port.
#[derive(Clone, Copy)]
pub(super) enum Selected {
    Actual(ActualSelector),
    Input(Option<u32>),
}

fn project_transfers(
    run: ExitRun<'_, '_, '_, '_, '_>,
    ambient: &Ambient<'_>,
    procedure: &SemanticProcedureValue,
    budget: &mut CodeQueryExecutionBudget,
    depth: u8,
    port: ValueTransferPort,
) -> Vec<PipelineValue> {
    let (language, limits) = (ambient.language, ambient.limits);
    let ExitRun {
        report,
        engine,
        summary,
        path,
        classification,
    } = run;
    let row_cap = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows)
        .saturating_add(1);
    // A cancelled summary has missing routes: none of its rows is an answer, and
    // the cancellation is already reported. A budget-refused one keeps its rows,
    // which carry the refusal as their own frontier.
    if interruption(engine.truncation, ambient.cancel)
        == Some(Incompleteness::Operational(
            DiagnosticExecutionCause::Cancelled,
        ))
    {
        report.cancel();
        return Vec::new();
    }
    let seed = build_drafts(
        report, engine, summary, &path, procedure, row_cap, depth, port, None,
    );
    // A call result the depth allows entering is replaced by what the callees
    // return, mapped back to this procedure's actuals, and an input by what its
    // callers pass; a cut of the seed's own rows is reported and marked on every
    // row that is left.
    let mut rows = super::value_transfers_interproc::enter_callees(
        ambient, report, engine, budget, procedure, depth, seed,
    );
    rows.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    debug_assert!(
        {
            let mut ids: Vec<_> = rows.iter().map(|draft| &draft.row.transfer_id).collect();
            ids.sort_unstable();
            ids.windows(2).all(|pair| pair[0] != pair[1])
        },
        "two value transfers have the same identity"
    );
    finish_budget_tail(
        &mut rows,
        classification,
        engine.truncation,
        language,
        "value-transfers",
        path.clone(),
        procedure.wire_id(),
        budget,
        limits,
        report.diagnostics,
        report.sink,
    );
    if rows
        .iter()
        .any(|draft| draft.row.feasibility == GuardedPathFeasibility::RepresentedCfgPath)
    {
        let diagnostic = bounded_diagnostic(
            "workspace",
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "value-transfers does not SMT-decide guard conjunctions; rows with feasibility: represented_cfg_path certify represented control-flow paths only",
            ),
            CodeQueryDiagnosticImpact::Advisory,
        );
        push_once(report.diagnostics, report.sink, diagnostic);
    }
    // Each cap that cut a retained chain is its own operational budget stop.
    for cap in [TRANSFER_CAP, ROW_TRANSFER_CAP] {
        if rows.iter().any(|draft| draft.cut_cap == Some(cap)) {
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!("value-transfers cut a transfer chain at its {cap}-transfer cap"),
                exhausted_root(
                    path.clone(),
                    procedure.wire_id(),
                    "guarded_paths/transfer_cap",
                    cap,
                    cap,
                ),
            );
        }
    }
    rows.into_iter()
        .map(|TransferDraft { row, location, .. }| {
            PipelineValue::ValueTransfer(Box::new(super::super::located_row::ValueTransferValue {
                row,
                procedure_file: procedure.file().clone(),
                event_location: location.map(|(file, span)| (file, Some(span))),
            }))
        })
        .collect()
}

/// One origin of an exit's returned value.
#[derive(Clone, Copy)]
pub(super) enum Leaf {
    /// A leaf operand of the payload.
    Operand(usize),
    /// A standard constructor with no operand, such as `None`.
    Root,
    /// A `?` exit: it returns a residual, not a value traced from its operand.
    Residual,
    /// A write whose written value has no operand the walk can start from.
    Untraced,
}

impl Leaf {
    pub(super) fn ordinal(self) -> u32 {
        match self {
            Self::Operand(index) => index as u32,
            Self::Root | Self::Residual | Self::Untraced => u32::MAX,
        }
    }
}

pub(super) fn leaves<'p>(
    payload: &'p ExitPayload,
    port: ValueTransferPort,
) -> Box<dyn Iterator<Item = Leaf> + 'p> {
    if port != ValueTransferPort::Return {
        // A call with no callee body has no port; a write whose value cannot be
        // traced still has its port, and that port is open.
        if payload.operands.is_empty() {
            return if payload.write.is_some() {
                Box::new(std::iter::once(Leaf::Untraced))
            } else {
                Box::new(std::iter::empty())
            };
        }
    } else if payload.origin.kind == ContractErrorOriginKind::TryPropagation {
        return Box::new(std::iter::once(Leaf::Residual));
    }
    if port == ValueTransferPort::Return && payload.operands.is_empty() {
        // A proven standard constructor with no operand (`None`) is a value
        // written in source. A bare `return;` returns none.
        return if payload.variant.is_some() {
            Box::new(std::iter::once(Leaf::Root))
        } else {
            Box::new(std::iter::empty())
        };
    }
    // A constructor with operands is an interior node; its operands are the
    // origins. One pass marks the parents, and the leaves are produced lazily so
    // the caller stops at its row limit.
    let mut has_children = vec![false; payload.operands.len()];
    for operand in &payload.operands {
        if let Some(parent) = operand.parent {
            has_children[parent as usize] = true;
        }
    }
    Box::new(
        has_children
            .into_iter()
            .enumerate()
            .filter(|(_, interior)| !interior)
            .map(|(index, _)| Leaf::Operand(index)),
    )
}

/// Where a leaf stops: the endpoint kind, and the open frontier that stops it
/// when it is not proven.
struct Source {
    kind: ValueTransferEndpointKind,
    place: Option<ContractPlace>,
    callee: Option<GuardedPathSiteRef>,
    depth_boundary: bool,
    open: Option<(GuardedPathOpenKind, String)>,
}

impl Source {
    fn closed(kind: ValueTransferEndpointKind) -> Self {
        Self {
            kind,
            place: None,
            callee: None,
            depth_boundary: false,
            open: None,
        }
    }

    fn stopped(kind: ValueTransferEndpointKind, open: GuardedPathOpenKind, detail: String) -> Self {
        Self {
            open: Some((open, detail)),
            ..Self::closed(kind)
        }
    }
}

/// The event a row's origins reach its port through.
struct Exit<'e> {
    port: ValueTransferPort,
    record: &'e GuardedPathEvent,
    payload: &'e ExitPayload,
}

/// The selected port of one row, and why the port itself is not proven.
struct PortSel {
    kind: ValueTransferSelectedPortKind,
    sink: ValueTransferEndpointKind,
    site: Option<GuardedPathSiteRef>,
    written: String,
    place: Option<ContractPlace>,
    callee: Option<GuardedPathSiteRef>,
    ordinal: Option<u32>,
    open: Option<String>,
    /// The byte span of `site` when the port is not at the event's own range.
    span: Option<std::ops::Range<usize>>,
}

impl Exit<'_> {
    /// The returned expression, the stored place, or the call operand.
    fn written(&self) -> String {
        self.payload
            .outcome
            .as_ref()
            .map(|outcome| outcome.written.clone())
            .or_else(|| self.record.target_or_place.clone())
            .unwrap_or_else(|| "<value>".to_owned())
    }

    /// The top-level operand a leaf's constructor chain ends at: the one a
    /// call port is identified by.
    fn top_operand(&self, leaf: Leaf) -> Option<&ContractOperand> {
        let Leaf::Operand(mut index) = leaf else {
            return None;
        };
        while let Some(parent) = self.payload.operands[index].parent {
            index = parent as usize;
        }
        self.payload.operands.get(index)
    }

    /// The port this row's leaf belongs to.
    fn port_of(&self, leaf: Leaf, exit_site: Option<GuardedPathSiteRef>) -> PortSel {
        let payload = self.payload;
        match self.port {
            ValueTransferPort::Argument => {
                let top = self
                    .top_operand(leaf)
                    .expect("a call port leaf is an operand");
                let call_port = payload
                    .ports
                    .get(top.position as usize)
                    .expect("a call operand belongs to a port");
                PortSel {
                    kind: if call_port.receiver {
                        ValueTransferSelectedPortKind::Receiver
                    } else {
                        ValueTransferSelectedPortKind::Argument
                    },
                    sink: ValueTransferEndpointKind::Argument,
                    // The actual argument's own expression, not the field or
                    // binding its value was traced to.
                    site: call_port.site.clone().or(exit_site),
                    written: call_port
                        .site
                        .as_ref()
                        .and_then(|site| site.snippet.clone())
                        .unwrap_or_else(|| top.written.clone()),
                    place: None,
                    callee: payload.call.clone(),
                    ordinal: (!call_port.receiver).then_some(call_port.ordinal),
                    open: None,
                    span: call_port.site.as_ref().and(call_port.span.clone()),
                }
            }
            ValueTransferPort::Write => {
                let write = payload
                    .write
                    .as_ref()
                    .expect("a write event records its port");
                PortSel {
                    kind: write.kind,
                    sink: if write.kind == ValueTransferSelectedPortKind::WriteLocal {
                        ValueTransferEndpointKind::Assigned
                    } else {
                        ValueTransferEndpointKind::Stored
                    },
                    site: write.binder.clone().or(exit_site),
                    written: write
                        .binder
                        .as_ref()
                        .and_then(|site| site.snippet.clone())
                        .or_else(|| write.target.clone())
                        .unwrap_or_else(|| self.written()),
                    place: write.place.clone(),
                    callee: None,
                    ordinal: None,
                    open: write.open.clone(),
                    span: write.binder.as_ref().and(write.binder_span.clone()),
                }
            }
            ValueTransferPort::Return | ValueTransferPort::Input => PortSel {
                kind: ValueTransferSelectedPortKind::Return,
                sink: ValueTransferEndpointKind::Returned,
                site: exit_site,
                written: self.written(),
                place: None,
                callee: None,
                ordinal: None,
                open: None,
                span: None,
            },
        }
    }

    fn source(&self, operand: &ContractOperand, depth: u8) -> Source {
        let label = format!("operand {} ({})", operand.index, operand.written);
        let steps = self.payload.steps.get(operand.index as usize);
        if steps.is_some_and(|steps| steps.path_unrepresentable) {
            return Source::stopped(
                ValueTransferEndpointKind::Open,
                GuardedPathOpenKind::ExitOperandOpen,
                format!(
                    "{label}: place_path_cap: the field path of this read is over the place path cap or has an unnamed segment"
                ),
            );
        }
        if operand.projection == ContractOperandProjection::TrySuccess {
            return Source::stopped(
                ValueTransferEndpointKind::Open,
                GuardedPathOpenKind::ExitOperandOpen,
                format!(
                    "{label}: try_success: the lowering approximates a `?` payload, so it is not an exact projection"
                ),
            );
        }
        match (operand.flow, operand.leaf, operand.open_reason) {
            (
                ContractOperandFlow::Open,
                ContractOperandLeaf::CallResult,
                Some(ContractOperandOpenReason::CallResultNotDescribed),
            ) => {
                let source = Source {
                    kind: ValueTransferEndpointKind::UnknownReturn,
                    place: None,
                    callee: operand.callee.clone(),
                    depth_boundary: depth == 0,
                    open: None,
                };
                if depth == 0 {
                    source
                } else {
                    Source {
                        open: Some((
                            GuardedPathOpenKind::CalleeNotEntered,
                            format!(
                                "{label}: callee_substitution_unsupported: the call result is not entered at depth {depth}"
                            ),
                        )),
                        ..source
                    }
                }
            }
            (ContractOperandFlow::Open, _, Some(ContractOperandOpenReason::LoopCarried)) => {
                Source::stopped(
                    ValueTransferEndpointKind::Recurrence,
                    GuardedPathOpenKind::ExitOperandOpen,
                    format!("{label}: loop_carried"),
                )
            }
            (ContractOperandFlow::Open, _, Some(reason)) => Source::stopped(
                ValueTransferEndpointKind::Open,
                GuardedPathOpenKind::ExitOperandOpen,
                format!("{label}: {}", reason.label()),
            ),
            (ContractOperandFlow::Open, _, None) => unreachable!("an open operand has a reason"),
            // A literal is closed only when its own syntax is an explicit literal.
            (ContractOperandFlow::Proven, ContractOperandLeaf::Literal, _) => {
                if steps.is_some_and(|steps| steps.explicit_literal) {
                    Source::closed(ValueTransferEndpointKind::Literal)
                } else {
                    Source::stopped(
                        ValueTransferEndpointKind::Open,
                        GuardedPathOpenKind::ExitOperandOpen,
                        format!("{label}: unproven_constant: not written as a literal"),
                    )
                }
            }
            // A standard constructor leaf (`None`) was resolved through the
            // identity hook, never from its text.
            // Only a nullary variant is a value without operands; a constructor
            // that lost its operands is not.
            (ContractOperandFlow::Proven, ContractOperandLeaf::Constructed, _) => {
                if steps.is_some_and(|steps| steps.constructor == Some(RustStdVariant::None)) {
                    Source::closed(ValueTransferEndpointKind::Literal)
                } else {
                    Source::stopped(
                        ValueTransferEndpointKind::Open,
                        GuardedPathOpenKind::ExitOperandOpen,
                        format!("{label}: constructor_operands_missing"),
                    )
                }
            }
            (
                ContractOperandFlow::Proven,
                leaf @ (ContractOperandLeaf::Parameter
                | ContractOperandLeaf::Receiver
                | ContractOperandLeaf::Field),
                _,
            ) => match steps.and_then(|steps| steps.place.as_ref()) {
                Some(place) => {
                    assert_eq!(
                        leaf == ContractOperandLeaf::Field,
                        !place.path.is_empty(),
                        "only a field read has a field path"
                    );
                    Source {
                        place: Some(place.clone()),
                        ..Source::closed(if leaf == ContractOperandLeaf::Field {
                            ValueTransferEndpointKind::InputField
                        } else {
                            ValueTransferEndpointKind::EntryValue
                        })
                    }
                }
                None => Source::stopped(
                    ValueTransferEndpointKind::Open,
                    GuardedPathOpenKind::ExitOperandOpen,
                    format!("{label}: no receiver or formal place is proven for this read"),
                ),
            },
            (
                ContractOperandFlow::Proven,
                ContractOperandLeaf::CallResult
                | ContractOperandLeaf::Binding
                | ContractOperandLeaf::Opaque,
                _,
            ) => unreachable!("an opaque or unresolved operand is open"),
        }
    }

    /// The transfers from a leaf to the exit, in execution order: the leaf's
    /// own, then for each constructor that consumes it the construct step and
    /// the transfers to that constructor's use. The chain is collected from the
    /// exit toward the origin, so a cap (or a segment its own walk cut) removes
    /// the origin end and the kept prefix stays connected to the exit. The flag
    /// names the cap that cut the chain, when one did.
    fn transfers(&self, leaf: Leaf) -> (Vec<ValueTransferStep>, Option<usize>) {
        let payload = self.payload;
        let mut out: Vec<ValueTransferStep> = Vec::new();
        let mut cut: Option<usize> = None;
        // Add a segment's steps, last first. `false` stops the collection: the
        // cap was hit or the segment's own walk stopped short of its origin.
        let mut take = |steps: &[ValueTransferStep], walk_cut: bool, out: &mut Vec<_>| {
            for step in steps.iter().rev() {
                if out.len() >= ROW_TRANSFER_CAP {
                    cut = Some(ROW_TRANSFER_CAP);
                    return false;
                }
                out.push(step.clone());
            }
            if walk_cut {
                cut = Some(TRANSFER_CAP);
            }
            !walk_cut
        };
        let construct = |site: Option<GuardedPathSiteRef>| ValueTransferStep {
            tag: ValueTransferTag::Construct,
            site,
            path: Vec::new(),
        };
        // The leaf and the constructors that consume it, innermost first.
        let mut chain = Vec::new();
        let mut current = match leaf {
            Leaf::Operand(index) => Some(index),
            Leaf::Root | Leaf::Residual | Leaf::Untraced => None,
        };
        while let Some(index) = current {
            chain.push(index);
            current = payload.operands[index].parent.map(|parent| parent as usize);
        }
        'collect: {
            if !take(
                &payload.root_steps.list,
                payload.root_steps.truncated,
                &mut out,
            ) {
                break 'collect;
            }
            if !chain.is_empty()
                && let Some(site) = &payload.root_construct
                && !take(&[construct(Some(site.clone()))], false, &mut out)
            {
                break 'collect;
            }
            for (position, index) in chain.iter().enumerate().rev() {
                // Every operand a returning exit traces has its transfers recorded.
                let steps = payload
                    .steps
                    .get(*index)
                    .expect("a traced operand has recorded transfers");
                if !take(&steps.list, steps.truncated, &mut out) {
                    break 'collect;
                }
                if position > 0 {
                    // The constructor producer's own call, not the use of its
                    // value.
                    let site = steps.origin.clone();
                    if !take(&[construct(site)], false, &mut out) {
                        break 'collect;
                    }
                }
            }
        }
        out.reverse();
        out.shrink_to_fit();
        (out, cut)
    }

    fn row(
        &self,
        leaf: Leaf,
        depth: u8,
        procedure: &GuardedPathProcedureRef,
        parts: &PathParts,
        mut open: Vec<GuardedPathOpenFrontier>,
    ) -> (
        CodeQueryValueTransfer,
        Option<usize>,
        Option<std::ops::Range<usize>>,
    ) {
        let payload = self.payload;
        // A synthetic event has no file, and then no site, as in contract cases.
        let exit_site = self.record.file.as_ref().map(|file| GuardedPathSiteRef {
            file: file.clone(),
            range: self.record.range,
            call_site_id: None,
            ast_id: None,
            // `written_operand` carries the expression; the site is the event's
            // own range.
            snippet: None,
        });
        let sel = self.port_of(leaf, exit_site.clone());
        let (mut source, mut written, mut site, transfers, cut_cap) = match leaf {
            Leaf::Operand(index) => {
                let operand = &payload.operands[index];
                let source = self.source(operand, depth);
                let (transfers, cut) = self.transfers(leaf);
                // The endpoint is the origin's own evidence, not the operand
                // expression the port wrote.
                let site = payload
                    .steps
                    .get(index)
                    .and_then(|steps| steps.origin.clone());
                let written = site
                    .as_ref()
                    .and_then(|site| site.snippet.clone())
                    .unwrap_or_else(|| operand.written.clone());
                (source, Some(written), site, transfers, cut)
            }
            Leaf::Root => {
                let (transfers, cut) = self.transfers(leaf);
                let site = payload.root_steps.origin.clone();
                let written = site.as_ref().and_then(|site| site.snippet.clone());
                // Only a nullary variant (`None`) is a value without operands.
                let source = if payload.variant == Some(RustStdVariant::None) {
                    Source::closed(ValueTransferEndpointKind::Literal)
                } else {
                    Source::stopped(
                        ValueTransferEndpointKind::Open,
                        GuardedPathOpenKind::ExitOperandOpen,
                        format!("{}: constructor_operands_missing", self.written()),
                    )
                };
                (source, written, site, transfers, cut)
            }
            Leaf::Residual => (
                Source::stopped(
                    ValueTransferEndpointKind::Open,
                    GuardedPathOpenKind::ExitOperandOpen,
                    format!(
                        "{}: try_propagation: the transfers of a `?` failure route's payload are not enumerated",
                        self.written()
                    ),
                ),
                Some(self.written()),
                // The origin is the `?` itself.
                exit_site.clone(),
                Vec::new(),
                None,
            ),
            Leaf::Untraced => (
                Source::stopped(
                    ValueTransferEndpointKind::Open,
                    GuardedPathOpenKind::ExitOperandOpen,
                    format!(
                        "{}: the written value has no traced operand",
                        self.written()
                    ),
                ),
                Some(self.written()),
                exit_site.clone(),
                Vec::new(),
                None,
            ),
        };
        let transfers_truncated = cut_cap.is_some();
        if transfers_truncated {
            // The kept transfers are the port end of the chain. Whatever origin
            // the leaf had is no longer connected to them, so the endpoint is
            // where the chain was cut.
            let first = transfers.first().and_then(|step| step.site.clone());
            written = first.as_ref().and_then(|site| site.snippet.clone());
            site = first;
            source = Source::stopped(
                ValueTransferEndpointKind::Open,
                GuardedPathOpenKind::BudgetExceeded,
                format!(
                    "the transfer chain of {} is longer than its transfer cap; the origin is cut",
                    sel.written
                ),
            );
        }
        // A closed endpoint is evidence the origin was found: without its own
        // location (a synthetic mapping) it is not proven.
        if source.open.is_none() && site.is_none() {
            source = Source::stopped(
                ValueTransferEndpointKind::Open,
                GuardedPathOpenKind::ExitOperandOpen,
                format!("{}: the origin has no source location", sel.written),
            );
        }
        // A port whose place is not trusted stops the sink the same way. Each
        // push re-sorts the list, so an index is read only after the last push.
        let stops = [
            source.open,
            sel.open
                .map(|detail| (GuardedPathOpenKind::ExitOperandOpen, detail)),
        ];
        for (kind, detail) in stops.iter().flatten() {
            push_open_at(
                &mut open,
                *kind,
                detail.clone(),
                FrontierAt::event(self.record),
            );
        }
        let index_of = |stop: &Option<(GuardedPathOpenKind, String)>| {
            stop.as_ref().map(|(kind, detail)| {
                open.iter()
                    .position(|frontier| frontier.kind == *kind && frontier.detail == *detail)
                    .expect("a pushed open is in the list") as u32
            })
        };
        let open_index = index_of(&stops[0]);
        let sink_open = index_of(&stops[1]);
        open.shrink_to_fit();
        let mut alternatives = Vec::new();
        super::expand::push_alternatives(&mut alternatives, 0, parts);
        alternatives.shrink_to_fit();
        let row = CodeQueryValueTransfer {
            transfer_id: String::new(),
            procedure: procedure.clone(),
            direction: ValueTransferDirection::Upstream,
            port: self.port,
            depth_requested: depth,
            selected_port: ValueTransferSelectedPort {
                kind: sel.kind,
                site: sel.site.clone(),
                written_operand: sel.written.clone(),
                place: sel.place,
                callee: sel.callee.clone(),
                ordinal: sel.ordinal,
            },
            source: ValueTransferEndpoint {
                kind: source.kind,
                site,
                written_operand: written,
                place: source.place,
                callee: source.callee,
                ordinal: None,
                depth_boundary: source.depth_boundary,
                open_index,
            },
            sink: ValueTransferEndpoint {
                kind: sel.sink,
                site: sel.site,
                written_operand: Some(sel.written),
                place: None,
                callee: sel.callee,
                ordinal: sel.ordinal,
                depth_boundary: false,
                open_index: sink_open,
            },
            transfers,
            transfers_truncated,
            guards: parts.guards.clone(),
            collapsed_branches: parts.collapsed_branches.clone(),
            alternatives,
            route_count: parts.route_count,
            loops: parts.loops.clone(),
            feasibility: parts.feasibility,
            proof: if open_index.is_some() || sink_open.is_some() {
                ValueTransferProof::OpenPrefix
            } else {
                ValueTransferProof::Closed
            },
            complete: open.is_empty(),
            open,
            call_frames: Vec::new(),
        };
        (row, cut_cap, sel.span)
    }
}

/// The row of one formal or the receiver: its own declaration is both ends, so
/// no route, event or transfer is involved. Above depth zero the callers that
/// would supply the value are not entered.
fn input_row(
    input: &InputPort,
    depth: u8,
    procedure: &GuardedPathProcedureRef,
) -> CodeQueryValueTransfer {
    let place = (!input.cfg_dependent).then(|| ContractPlace {
        port: match input.formal {
            Some(index) => ContractPort::Formal { index },
            None => ContractPort::Receiver,
        },
        path: Vec::new(),
    });
    let mut open = Vec::new();
    let mut stop = None;
    if input.cfg_dependent {
        stop = Some((
            GuardedPathOpenKind::ExitOperandOpen,
            format!(
                "{}: cfg_dependent_formal: the position of this formal depends on the cfg configuration",
                input.written
            ),
        ));
    } else if input.pattern {
        stop = Some((
            GuardedPathOpenKind::ExitOperandOpen,
            format!(
                "{}: pattern_parameter: a destructured parameter has no single binding",
                input.written
            ),
        ));
    } else if input.site.is_none() {
        stop = Some((
            GuardedPathOpenKind::ExitOperandOpen,
            format!("{}: the declaration has no source location", input.written),
        ));
    } else if depth > 0 {
        stop = Some((
            GuardedPathOpenKind::IncompleteCallers,
            format!(
                "{}: callers are not entered at depth {depth}; caller substitution is not implemented",
                input.written
            ),
        ));
    }
    // The procedure-level gaps are applied by `finalize_row`.
    let open_index = stop.map(|(kind, detail)| {
        push_open_at(&mut open, kind, detail.clone(), FrontierAt::nowhere());
        open.iter()
            .position(|frontier| frontier.kind == kind && frontier.detail == detail)
            .expect("a pushed open is in the list") as u32
    });
    open.shrink_to_fit();
    let endpoint = |kind| ValueTransferEndpoint {
        kind,
        site: input.site.clone(),
        written_operand: Some(input.written.clone()),
        place: None,
        callee: None,
        ordinal: None,
        depth_boundary: false,
        open_index: None,
    };
    let mut source = endpoint(if input.pattern || input.cfg_dependent {
        ValueTransferEndpointKind::Open
    } else {
        ValueTransferEndpointKind::EntryValue
    });
    source.place = place.clone().filter(|_| !input.pattern);
    source.open_index = open_index;
    CodeQueryValueTransfer {
        transfer_id: String::new(),
        procedure: procedure.clone(),
        direction: ValueTransferDirection::Upstream,
        port: ValueTransferPort::Input,
        depth_requested: depth,
        selected_port: ValueTransferSelectedPort {
            kind: if input.receiver_declaration {
                ValueTransferSelectedPortKind::ReceiverFormal
            } else {
                ValueTransferSelectedPortKind::Formal
            },
            site: input.site.clone(),
            written_operand: input.written.clone(),
            place,
            callee: None,
            ordinal: input.formal,
        },
        source,
        sink: endpoint(ValueTransferEndpointKind::Formal),
        transfers: Vec::new(),
        transfers_truncated: false,
        guards: Vec::new(),
        collapsed_branches: Vec::new(),
        alternatives: Vec::new(),
        // The entry is the one route to a declaration, with no guard on it.
        route_count: 1,
        loops: Vec::new(),
        feasibility: GuardedPathFeasibility::ConstantProven,
        proof: if open_index.is_some() {
            ValueTransferProof::OpenPrefix
        } else {
            ValueTransferProof::Closed
        },
        complete: open.is_empty(),
        open,
        call_frames: Vec::new(),
    }
}

/// The heap bytes of one endpoint: the strings and sites it owns.
fn endpoint_bytes(endpoint: &ValueTransferEndpoint) -> usize {
    site_heap(&endpoint.site)
        + site_heap(&endpoint.callee)
        + endpoint
            .written_operand
            .as_ref()
            .map_or(0, String::capacity)
        + endpoint
            .place
            .as_ref()
            .map_or(0, super::state_effects::place_heap)
}

/// What distinguishes two rows of one exit and route that the query's depth or
/// the proof changes: the transfer id is the pipeline key, so rows that differ
/// in any of these must not collapse.
pub(super) fn push_row_identity(row: &CodeQueryValueTransfer, digest: &mut LengthDelimitedDigest) {
    let site = |digest: &mut LengthDelimitedDigest, site: &Option<GuardedPathSiteRef>| match site {
        Some(site) => {
            digest.push(site.file.as_bytes());
            digest.push(format!("{:?}", site.range).as_bytes());
        }
        None => digest.push(b"-"),
    };
    let site_identity = |digest: &mut LengthDelimitedDigest, site: &Option<GuardedPathSiteRef>| {
        if let Some(site) = site {
            digest.push(site.call_site_id.as_deref().unwrap_or_default().as_bytes());
            digest.push(site.ast_id.as_deref().unwrap_or_default().as_bytes());
        } else {
            digest.push(b"-");
        }
    };
    let port = &row.selected_port;
    digest.push(row.direction.label().as_bytes());
    digest.push(&[row.depth_requested]);
    digest.push(row.proof.label().as_bytes());
    // The selected port: what it is, where, which call and argument, which
    // place, and what was written. A tuple field `.0` and an index `[0]` differ
    // by site and written text, never by an encoded path.
    digest.push(port.kind.label().as_bytes());
    site(digest, &port.site);
    site(digest, &port.callee);
    digest.push(&port.ordinal.map_or([0xff; 4], u32::to_le_bytes));
    digest.push(format!("{:?}", port.place).as_bytes());
    digest.push(port.written_operand.as_bytes());
    for endpoint in [&row.source, &row.sink] {
        digest.push(endpoint.kind.label().as_bytes());
        site(digest, &endpoint.site);
        if row.direction == ValueTransferDirection::Downstream {
            digest.push(
                endpoint
                    .written_operand
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            digest.push(&[u8::from(endpoint.depth_boundary)]);
            site_identity(digest, &endpoint.site);
            site_identity(digest, &endpoint.callee);
            digest.push(format!("{:?}", endpoint.place).as_bytes());
            site(digest, &endpoint.callee);
            digest.push(format!("{:?}", endpoint.ordinal).as_bytes());
        }
    }
    for open in &row.open {
        digest.push(format!("{:?}", open.kind).as_bytes());
    }
}

/// What a row owns, by capacity: one charge for everything it retains.
pub(super) fn row_bytes(row: &CodeQueryValueTransfer) -> usize {
    1024 + super::summary::estimate_witnesses(
        &row.collapsed_branches,
        &row.guards,
        &[],
        &[],
        &row.alternatives,
        &[],
        &row.loops,
        &row.open,
    ) + list_heap(&row.transfers, step_heap)
        + endpoint_bytes(&row.source)
        + endpoint_bytes(&row.sink)
        + site_heap(&row.selected_port.site)
        + site_heap(&row.selected_port.callee)
        + row
            .selected_port
            .place
            .as_ref()
            .map_or(0, super::state_effects::place_heap)
        + row.selected_port.written_operand.capacity()
        + list_heap(&row.call_frames, frame_heap)
}

/// What a call's bindings own: every binding's formal, actual and kind text.
#[allow(clippy::ptr_arg)] // `list_heap` counts the vector's capacity
pub(super) fn bindings_bytes(bindings: &Vec<GuardedPathBinding>) -> usize {
    list_heap(bindings, |binding: &GuardedPathBinding| {
        binding.formal.capacity()
            + binding.actual.as_ref().map_or(0, String::capacity)
            + binding.kind.capacity()
    })
}

/// What a call frame owns beyond its struct: the call site, the callee's
/// reference and every binding's formal, actual and kind text.
fn frame_heap(frame: &GuardedPathCallFrame) -> usize {
    let optional = |text: &Option<String>| text.as_ref().map_or(0, String::capacity);
    let site = &frame.call_site;
    site.file.capacity()
        + optional(&site.call_site_id)
        + optional(&site.ast_id)
        + optional(&site.snippet)
        + frame.callee.file.capacity()
        + frame.callee.name.capacity()
        + optional(&frame.callee.declaration_id)
        + optional(&frame.callee.procedure_id)
        + bindings_bytes(&frame.bindings)
}
