//! Row composition across call frames.
//!
//! A row whose event is `depth` frames away from the query's seed is the
//! concatenation of one `PathParts` per frame: the path in each caller up to
//! its call site, then the path in the procedure that owns the event. Every
//! frame's parts come from the handle-free `ProcedureSummary` computed once
//! per procedure, so a shared callee or caller is analyzed once however many
//! chains pass through it.

use super::interproc::{Arena, CallResolution, CallerEdge, Chain, ProjectedReturn, Report};
use super::summary::{EventDetail, EventFacts, ProcedureSummary};
use super::traverse::{LocatedGuardedMatch, LocatedOmitted, PathParts, push_open};
use super::*;
use crate::analyzer::semantic::{CallSiteId, ReturnTransferKind};

/// Merge one frame's ordinary opens while retaining omitted predecessor items
/// as structured data until all frames have been joined. The list-detail
/// aggregate is structured in `PathParts::omitted_open`, so the kind it shares
/// with a macro-specific open is never the only thing a merge looks at.
fn merge_part_opens(
    open: &mut Vec<GuardedPathOpenFrontier>,
    omitted: &mut Vec<LocatedOmitted>,
    omitted_location: &mut Option<(Option<String>, Option<CodeQueryRange>)>,
    guarded_match: &mut Vec<LocatedGuardedMatch>,
    guarded_location: &mut Option<(Option<String>, Option<CodeQueryRange>)>,
    parts: &PathParts,
) {
    omitted.extend(parts.omitted.iter().cloned());
    guarded_match.extend(parts.guarded_match.iter().cloned());
    if let Some(location) = &parts.omitted_open
        && omitted_location
            .as_ref()
            .is_none_or(|current| location < current)
    {
        *omitted_location = Some(location.clone());
    }
    for frontier in &parts.open {
        if frontier.kind == GuardedPathOpenKind::GuardedMatchDispatchOpen {
            let location = (frontier.file.clone(), frontier.range);
            if guarded_location
                .as_ref()
                .is_none_or(|current| &location < current)
            {
                *guarded_location = Some(location);
            }
        } else {
            push_open(
                open,
                frontier.kind,
                frontier.detail.clone(),
                frontier.file.clone(),
                frontier.range,
            );
        }
    }
}

pub(super) fn finish_omitted_opens(
    open: &mut Vec<GuardedPathOpenFrontier>,
    mut omitted: Vec<LocatedOmitted>,
    location: Option<(Option<String>, Option<CodeQueryRange>)>,
) {
    omitted.sort_unstable();
    omitted.dedup();
    if !omitted.is_empty() {
        let (file, range) = location.expect("omitted predecessors have an open location");
        push_open(
            open,
            GuardedPathOpenKind::OmittedPredecessorOpen,
            format!("predecessors with unmodeled expansion reach the event: {omitted:?}"),
            file,
            range,
        );
    }
}

fn finish_guarded_match_opens(
    open: &mut Vec<GuardedPathOpenFrontier>,
    mut guarded: Vec<LocatedGuardedMatch>,
    location: Option<(Option<String>, Option<CodeQueryRange>)>,
) {
    guarded.sort_unstable();
    guarded.dedup();
    if !guarded.is_empty() {
        let (file, range) = location.expect("guarded match arms have an open location");
        push_open(
            open,
            GuardedPathOpenKind::GuardedMatchDispatchOpen,
            format!(
                "earlier match arms {guarded:?} have `if` guards, so their patterns may match without being selected"
            ),
            file,
            range,
        );
    }
}

/// One call from a caller frame into the next frame.
#[derive(Clone)]
pub(super) struct FrameRef {
    pub(super) procedure: usize,
    pub(super) event: usize,
    pub(super) path: usize,
    pub(super) call: GuardedPathCallFrame,
    /// Gaps in the dispatch of this call. Every row below the call inherits
    /// them, whether or not the call's own row was selected.
    pub(super) dispatch_opens: Vec<(GuardedPathOpenKind, String)>,
}

/// The summaries of every visited procedure and the query's cumulative
/// path-state charge.
pub(super) struct Engine<'a, 's, 'q> {
    pub(super) account: &'a super::super::semantic::GuardedPathsResidentAccount<'s, 'q>,
    anchors: std::cell::RefCell<HashMap<(usize, usize), RowDraft>>,
    refused_events: std::cell::RefCell<HashSet<(usize, usize)>>,
    pub(super) skipped: std::cell::RefCell<Vec<String>>,
    summaries: Vec<Option<ProcedureSummary>>,
    pub(super) states: usize,
    pub(super) truncation: Truncation,
    /// Composed rows or caller frames did not fit the shared resident pool.
    pub(super) draft_budget_exhausted: std::cell::Cell<bool>,
}

impl<'a, 's, 'q> Engine<'a, 's, 'q> {
    pub(super) fn new(
        account: &'a super::super::semantic::GuardedPathsResidentAccount<'s, 'q>,
        summaries: Vec<Option<ProcedureSummary>>,
        states: usize,
        truncation: Truncation,
    ) -> Self {
        Self {
            account,
            summaries,
            states,
            truncation,
            anchors: Default::default(),
            refused_events: Default::default(),
            skipped: Default::default(),
            draft_budget_exhausted: std::cell::Cell::new(false),
        }
    }

    pub(super) fn charge(&self, bytes: usize) -> bool {
        if !self.account.admit(bytes) {
            self.draft_budget_exhausted.set(true);
            return false;
        }
        true
    }

    fn event_key(draft: &RowDraft) -> (usize, usize) {
        draft.event_ordinal
    }

    /// Retain all routes of a leaf or roll them back to one pre-admitted anchor.
    fn retain(&self, drafts: &mut Vec<RowDraft>, draft: RowDraft, anchor: RowDraft) -> bool {
        let key = Self::event_key(&draft);
        if self.refused_events.borrow().contains(&key) {
            return false;
        }
        if !self.anchors.borrow().contains_key(&key) {
            if !self.charge(super::summary::estimate_row_bytes(&anchor.row)) {
                self.skipped.borrow_mut().push(format!("guarded-paths skipped event ({:?}, {:?}): its composed anchor did not fit resident memory", anchor.row.event.file, anchor.row.event.range));
                self.refused_events.borrow_mut().insert(key);
                return false;
            }
            self.anchors.borrow_mut().insert(key, anchor);
        }
        if self.charge(super::summary::estimate_row_bytes(&draft.row)) {
            drafts.push(draft);
            return true;
        }
        drafts.retain(|old| {
            if Self::event_key(old) == key {
                self.account
                    .release(super::summary::estimate_row_bytes(&old.row));
                false
            } else {
                true
            }
        });
        drafts.shrink_to(drafts.len() + 1);
        drafts.push(
            self.anchors
                .borrow_mut()
                .remove(&key)
                .expect("event anchor reserved before routes"),
        );
        self.refused_events.borrow_mut().insert(key);
        false
    }

    pub(super) fn analyzed(&self, procedure: usize) -> bool {
        self.summaries[procedure].is_some()
    }

    /// The summary of a procedure, absent when a budget or cancellation ended
    /// summarization before it.
    pub(super) fn try_summary(&self, procedure: usize) -> Option<&ProcedureSummary> {
        self.summaries[procedure].as_ref()
    }

    fn summary(&self, procedure: usize) -> &ProcedureSummary {
        self.summaries[procedure]
            .as_ref()
            .expect("a visited procedure with rows has a summary")
    }

    fn facts(&self, procedure: usize, event: usize) -> &EventFacts {
        &self.summary(procedure).events[event]
    }

    fn detail(&self, procedure: usize, event: usize) -> &EventDetail {
        self.facts(procedure, event)
            .detail
            .as_ref()
            .expect("a selected or expanded event has its detail")
    }

    fn stop_on_cancel(&mut self, cancel: &CancellationToken) -> bool {
        if cancel.is_cancelled() {
            self.truncation = Truncation::Cancelled;
        }
        matches!(self.truncation, Truncation::Cancelled)
    }

    pub(super) fn path_count(&self, procedure: usize, event: usize) -> usize {
        self.detail(procedure, event).parts.len()
    }

    /// The classification gaps of every summarized event.
    pub(super) fn classification(&self) -> impl Iterator<Item = &(GuardedPathOpenKind, String)> {
        self.summaries
            .iter()
            .flatten()
            .flat_map(|summary| summary.classification.iter())
    }

    /// The frame that enters the next procedure through the call at `event`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn frame(
        &self,
        procedure: usize,
        event: usize,
        path: usize,
        depth: usize,
        callee: usize,
        bindings: Vec<GuardedPathBinding>,
        dispatch_opens: Vec<(GuardedPathOpenKind, String)>,
    ) -> FrameRef {
        FrameRef {
            procedure,
            event,
            path,
            call: GuardedPathCallFrame {
                depth: depth as u8,
                call_site: self
                    .detail(procedure, event)
                    .site
                    .clone()
                    .expect("a call event has its site"),
                callee: self.summary(callee).reference.clone(),
                bindings,
                async_mode: GuardedPathAsyncMode::Sync,
            },
            dispatch_opens,
        }
    }

    /// Push the route part of a row's identity into `digest`: for each caller
    /// frame its tag, procedure, call site, call event index and identity key,
    /// then the final procedure's identity key. The direction, and anything
    /// else that depends on the operator, is the caller's to push.
    pub(super) fn push_route_identity(
        &self,
        frames: &[&FrameRef],
        final_parts: &PathParts,
        digest: &mut LengthDelimitedDigest,
    ) {
        let key_bytes =
            |key: &[u32]| -> Vec<u8> { key.iter().flat_map(|value| value.to_le_bytes()).collect() };
        for frame in frames {
            let call_facts = self.facts(frame.procedure, frame.event);
            let frame_detail = self.detail(frame.procedure, frame.event);
            let parts = if frame.path == usize::MAX {
                &frame_detail.anchor
            } else {
                &frame_detail.parts[frame.path]
            };
            digest.push(if parts.anchor { b"anchor" } else { b"family" });
            digest.push(
                self.summary(frame.procedure)
                    .reference
                    .procedure_id
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            digest.push(
                frame
                    .call
                    .call_site
                    .call_site_id
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            );
            digest.push(&u64::from(call_facts.index).to_le_bytes());
            digest.push(&key_bytes(parts.identity_key()));
        }
        digest.push(&key_bytes(final_parts.identity_key()));
    }

    /// Assemble one row: `frames` are the caller frames in call order and
    /// `last` names the event, with the path index, in the procedure that owns
    /// it.
    pub(super) fn compose(
        &self,
        frames: &[&FrameRef],
        seed: usize,
        entry: usize,
        direction: GuardedPathDirection,
        last: (usize, usize, usize),
        pivot: Option<GuardedPathSiteRef>,
    ) -> RowDraft {
        let (last_procedure, last_event, last_path) = last;
        let owner = self.summary(last_procedure);
        let facts = self.facts(last_procedure, last_event);
        let detail = self.detail(last_procedure, last_event);
        let event_file = detail.record.file.clone();
        let event_range = detail.record.range;
        let final_parts = if last_path == usize::MAX {
            &detail.anchor
        } else {
            &detail.parts[last_path]
        };
        let mut represented = final_parts.feasibility == GuardedPathFeasibility::RepresentedCfgPath;

        let mut collapsed_branches = Vec::new();
        let mut guards = Vec::new();
        let mut prior = Vec::new();
        let mut may_prior = Vec::new();
        let mut held = Vec::new();
        let mut loops = Vec::new();
        let mut open = Vec::new();
        let mut omitted = Vec::new();
        let mut omitted_location = None;
        let mut guarded_match = Vec::new();
        let mut guarded_location = None;
        let mut non_constant = 0usize;
        let mut alternatives = Vec::new();
        let mut route_count = 1u64;
        let mut sort_key = vec![frames.len() as u32];
        let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.guarded_path.v1");
        digest.push(if final_parts.anchor {
            b"anchor"
        } else {
            b"family"
        });
        self.push_route_identity(frames, final_parts, &mut digest);
        for frame in frames {
            let call_facts = self.facts(frame.procedure, frame.event);
            let frame_detail = self.detail(frame.procedure, frame.event);
            let parts = if frame.path == usize::MAX {
                &frame_detail.anchor
            } else {
                &frame_detail.parts[frame.path]
            };
            represented |= parts.feasibility == GuardedPathFeasibility::RepresentedCfgPath;
            collapsed_branches.extend(parts.collapsed_branches.iter().cloned());
            push_alternatives(&mut alternatives, guards.len(), parts);
            route_count = route_count.saturating_mul(parts.route_count);
            guards.extend(parts.guards.iter().cloned());
            prior.extend(parts.prior.iter().cloned());
            may_prior.extend(parts.may_prior.iter().cloned());
            held.extend(parts.held.iter().cloned());
            loops.extend(parts.loops.iter().cloned());
            merge_part_opens(
                &mut open,
                &mut omitted,
                &mut omitted_location,
                &mut guarded_match,
                &mut guarded_location,
                parts,
            );
            for (kind, detail) in &frame.dispatch_opens {
                push_open(
                    &mut open,
                    *kind,
                    detail.clone(),
                    Some(frame.call.call_site.file.clone()),
                    frame.call.call_site.range,
                );
            }
            non_constant += parts.non_constant_guards;
            sort_key.extend([frame.procedure as u32, call_facts.point, call_facts.index]);
            sort_key.extend(parts.identity_key());
            sort_key.push(u32::MAX);
        }
        collapsed_branches.extend(final_parts.collapsed_branches.iter().cloned());
        collapsed_branches.sort_unstable_by(|a, b| (&a.file, a.range).cmp(&(&b.file, b.range)));
        collapsed_branches.dedup();
        push_alternatives(&mut alternatives, guards.len(), final_parts);
        route_count = route_count.saturating_mul(final_parts.route_count);
        guards.extend(final_parts.guards.iter().cloned());
        prior.extend(final_parts.prior.iter().cloned());
        may_prior.extend(final_parts.may_prior.iter().cloned());
        held.extend(final_parts.held.iter().cloned());
        brokk_bifrost_rql_api::structural::sort_guarded_path_held(&mut held);
        loops.extend(final_parts.loops.iter().cloned());
        merge_part_opens(
            &mut open,
            &mut omitted,
            &mut omitted_location,
            &mut guarded_match,
            &mut guarded_location,
            final_parts,
        );
        finish_omitted_opens(&mut open, omitted, omitted_location);
        finish_guarded_match_opens(&mut open, guarded_match, guarded_location);
        non_constant += final_parts.non_constant_guards;
        if let Some(reason) = &detail.continuation_open {
            push_open(
                &mut open,
                GuardedPathOpenKind::UnresolvedContinuation,
                reason.clone(),
                event_file.clone(),
                event_range,
            );
        }
        digest.push(
            owner
                .reference
                .procedure_id
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
        );
        digest.push(
            detail
                .record
                .point_id
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
        );
        digest.push(&u64::from(facts.index).to_le_bytes());
        digest.push(direction.label().as_bytes());
        sort_key.extend([facts.point, facts.index]);
        sort_key.extend(final_parts.identity_key());
        if final_parts.anchor {
            sort_key.push(u32::MAX);
        }
        let continuation = detail.continuation.clone();
        let complete = open.is_empty() && continuation.complete;
        let conditional_raise = matches!(
            detail.record.raise_certainty,
            Some(
                GuardedPathRaiseCertainty::ConditionalAssertion
                    | GuardedPathRaiseCertainty::ConditionalDebugAssertion
            )
        ) || detail.record.cfg_gate.is_some();
        let row = CodeQueryGuardedPath {
            path_id: digest.finish().to_string(),
            direction,
            depth: frames.len() as u8,
            procedure: self.summary(seed).reference.clone(),
            entry: self.summary(entry).reference.clone(),
            pivot,
            event: detail.record.clone(),
            collapsed_branches,
            guards,
            calls: frames.iter().map(|frame| frame.call.clone()).collect(),
            prior,
            may_prior,
            alternatives,
            route_count,
            held,
            continuation,
            loops,
            feasibility: if non_constant == 0 && !represented && !conditional_raise {
                GuardedPathFeasibility::ConstantProven
            } else {
                GuardedPathFeasibility::RepresentedCfgPath
            },
            open,
            complete,
        };
        RowDraft {
            event_ordinal: (last_procedure, last_event),
            row,
            event_location: detail
                .location
                .as_ref()
                .map(|(file, span)| (file.clone(), Some(span.clone()))),
            sort_key,
        }
    }
}

/// Append the decisions a frame folded, positioned among the row's guards.
pub(super) fn push_alternatives(
    alternatives: &mut Vec<GuardedPathAlternatives>,
    guards_before: usize,
    parts: &PathParts,
) {
    for (after_guard, group) in &parts.alternatives {
        let mut alt = group.alt.clone();
        alt.after_guard = guards_before as u32 + after_guard;
        alternatives.push(alt);
    }
}

/// What the walk learned about one call event: the frontiers its own rows
/// carry, the body it may enter, and the async mode the dispatch certifies.
#[derive(Default)]
pub(super) struct CallFacts {
    pub(super) opens: Vec<(GuardedPathOpenKind, String)>,
    pub(super) async_mode: Option<GuardedPathAsyncMode>,
    /// Indexes into `CallResolution::callees` the walk enters.
    pub(super) enter: Vec<usize>,
}

/// Judge one call event of a procedure at frame `level`. Every query-level
/// consequence is reported here, whether or not the event's rows survive a
/// later event filter or row cap.
#[allow(clippy::too_many_arguments)]
pub(super) fn call_facts(
    resolution: Option<&CallResolution>,
    current_mode: Option<GuardedPathAsyncMode>,
    level: usize,
    depth: u8,
    stack: &[usize],
    arena: &Arena,
    analyzed: impl Fn(usize) -> bool,
    report: &mut Report<'_>,
) -> CallFacts {
    let mut facts = CallFacts::default();
    let Some(resolution) = resolution else {
        facts.opens.push((
            GuardedPathOpenKind::IncompleteDispatch,
            "the call was not resolved before the resolution budget ended".to_owned(),
        ));
        return facts;
    };
    for finding in &resolution.findings {
        facts.opens.push((finding.kind, finding.detail.clone()));
        report.typed(
            finding.code,
            finding.incompleteness,
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                if matches!(
                    finding.code,
                    CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                        | CodeQueryDiagnosticCode::SemanticBudgetExhausted
                ) {
                    brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                } else {
                    0
                },
                format_args!("guarded-paths: {:?}: {}", finding.kind, finding.detail),
            ),
        );
    }
    if let Some(detail) = &resolution.deferred {
        facts
            .opens
            .push((GuardedPathOpenKind::AsyncActivationUnproven, detail.clone()));
        facts.async_mode = Some(match current_mode {
            Some(GuardedPathAsyncMode::Awaited) => GuardedPathAsyncMode::Awaited,
            Some(GuardedPathAsyncMode::DeferredUnverified) => {
                GuardedPathAsyncMode::DeferredUnverified
            }
            _ => GuardedPathAsyncMode::DeferredConstruction,
        });
        report.partial(brokk_bifrost_core::bounded_prose!(
            "guarded-paths: AsyncActivationUnproven: {detail}; the body is not inlined"
        ));
    }
    let mut depth_bound = false;
    for (index, callee) in resolution.callees.iter().enumerate() {
        if let Some(on_stack) = arena.index_of(&callee.key)
            && stack.contains(&on_stack)
        {
            let detail = format!(
                "the callee {} is already on the active call stack; its body is not entered again",
                callee.name
            );
            facts
                .opens
                .push((GuardedPathOpenKind::RecursionCycle, detail.clone()));
            report.partial(brokk_bifrost_core::bounded_prose!(
                "guarded-paths: RecursionCycle: {detail}"
            ));
            continue;
        }
        if level >= depth as usize {
            depth_bound = true;
            continue;
        }
        match callee.procedure {
            Some(entered) if analyzed(entered) => facts.enter.push(index),
            Some(_) => {
                let detail = "a callee body could not be analyzed".to_owned();
                facts
                    .opens
                    .push((GuardedPathOpenKind::IncompleteDispatch, detail.clone()));
                report.partial(brokk_bifrost_core::bounded_prose!(
                    "guarded-paths: IncompleteDispatch: {detail}"
                ));
            }
            // The cap that stopped interning already named itself.
            None => {}
        }
    }
    if depth_bound {
        let detail = format!("callee bodies beyond :depth {depth} are not expanded");
        facts
            .opens
            .push((GuardedPathOpenKind::DepthBoundReached, detail.clone()));
        report.declared_bound(brokk_bifrost_core::bounded_prose!(
            "guarded-paths: DepthBoundReached: {detail}"
        ));
    }
    facts
}

/// Attach a call event's frontiers and certified async mode to one of its rows.
pub(super) fn decorate_call_row(draft: &mut RowDraft, facts: &CallFacts) {
    if let Some(mode) = facts.async_mode {
        draft.row.event.async_mode = Some(mode);
    }
    let (file, range) = (draft.row.event.file.clone(), draft.row.event.range);
    for (kind, detail) in &facts.opens {
        push_open(
            &mut draft.row.open,
            *kind,
            detail.clone(),
            file.clone(),
            range,
        );
    }
    if !facts.opens.is_empty() {
        draft.row.complete = false;
    }
}

/// The outgoing walk: depth-first over call chains from the seed.
#[allow(clippy::too_many_arguments)]
pub(super) fn outgoing_rows(
    engine: &mut Engine<'_, '_, '_>,
    arena: &Arena,
    resolutions: &HashMap<(usize, CallSiteId), CallResolution>,
    report: &mut Report<'_>,
    cancel: &CancellationToken,
    wanted: &dyn Fn(GuardedPathEventKind) -> bool,
    pinned: Option<&[CallSiteId]>,
    depth: u8,
    row_cap: usize,
) -> Vec<RowDraft> {
    /// The frames above a cursor form a parent-pointer chain, so queuing a
    /// child shares every ancestor frame instead of copying it.
    struct FrameNode<'a> {
        parent: Option<std::rc::Rc<FrameNode<'a>>>,
        frame: FrameRef,
        refund: &'a dyn Fn(usize),
        bytes: usize,
    }
    impl Drop for FrameNode<'_> {
        fn drop(&mut self) {
            (self.refund)(self.bytes);
        }
    }
    struct Cursor<'a> {
        tail: Option<std::rc::Rc<FrameNode<'a>>>,
        level: usize,
        procedure: usize,
    }
    /// The frames from the root down to this cursor's procedure.
    fn frames_of<'a>(tail: &'a Option<std::rc::Rc<FrameNode<'_>>>) -> Vec<&'a FrameRef> {
        let mut frames = Vec::new();
        let mut node = tail.as_deref();
        while let Some(current) = node {
            frames.push(&current.frame);
            node = current.parent.as_deref();
        }
        frames.reverse();
        frames
    }
    let account = engine.account;
    let refund = |bytes| account.release(bytes);
    let mut drafts: Vec<RowDraft> = Vec::new();
    if engine.try_summary(0).is_none() {
        return drafts;
    }
    let mut stack = vec![Cursor {
        tail: None,
        level: 0,
        procedure: 0,
    }];
    'cursors: while let Some(cursor) = stack.pop() {
        if engine.stop_on_cancel(cancel) || drafts.len() >= row_cap {
            break;
        }
        let level = cursor.level;
        let procedure = cursor.procedure;
        let event_count = engine.summary(procedure).events.len();
        let frames = frames_of(&cursor.tail);
        let active: Vec<usize> = frames
            .iter()
            .map(|frame| frame.procedure)
            .chain([procedure])
            .collect();
        let mut children = Vec::new();
        for event_index in 0..event_count {
            if engine.stop_on_cancel(cancel) || drafts.len() >= row_cap {
                break 'cursors;
            }
            let (kind, call_site, mode, has_detail) = {
                let facts = engine.facts(procedure, event_index);
                (
                    facts.kind,
                    facts.call_site,
                    facts.async_mode,
                    facts.detail.is_some(),
                )
            };
            if !has_detail {
                continue;
            }
            let path_count = engine.path_count(procedure, event_index);
            if path_count == 0 {
                continue;
            }
            // A pinned seed names an exact call site; a macro call the
            // classification reclassified (`panic!`) is still that site, and
            // the `:event` filter decides whether it is emitted.
            let pin_ok = level != 0
                || pinned.is_none_or(|pinned| call_site.is_some_and(|site| pinned.contains(&site)));
            let selected = wanted(kind) && pin_ok;
            let is_call = kind == GuardedPathEventKind::Call && call_site.is_some();
            let facts = (depth >= 1 && is_call && pin_ok).then(|| {
                call_facts(
                    resolutions.get(&(procedure, call_site.expect("a call event has a site"))),
                    mode,
                    level,
                    depth,
                    &active,
                    arena,
                    |entered| engine.analyzed(entered),
                    report,
                )
            });
            let enters = facts.as_ref().is_some_and(|facts| !facts.enter.is_empty());
            if !selected && !enters {
                continue;
            }

            for path in 0..path_count {
                if cancel.is_cancelled() {
                    engine.truncation = Truncation::Cancelled;
                    break 'cursors;
                }
                if drafts.len() >= row_cap {
                    break 'cursors;
                }
                if selected {
                    let mut draft = engine.compose(
                        &frames,
                        0,
                        0,
                        GuardedPathDirection::Outgoing,
                        (procedure, event_index, path),
                        None,
                    );
                    if let Some(facts) = &facts {
                        decorate_call_row(&mut draft, facts);
                    }
                    let anchor = engine.compose(
                        &frames,
                        0,
                        0,
                        GuardedPathDirection::Outgoing,
                        (procedure, event_index, usize::MAX),
                        None,
                    );
                    if !engine.retain(&mut drafts, draft, anchor) {
                        break;
                    }
                }
                if let Some(facts) = &facts
                    && !facts.enter.is_empty()
                {
                    let site = call_site.expect("a call event has a site");
                    let Some(resolution) = resolutions.get(&(procedure, site)) else {
                        continue;
                    };
                    for index in &facts.enter {
                        let callee = &resolution.callees[*index];
                        let entered = callee.procedure.expect("an entered callee is interned");
                        let frame = engine.frame(
                            procedure,
                            event_index,
                            path,
                            level + 1,
                            entered,
                            callee.bindings.clone(),
                            facts.opens.clone(),
                        );
                        let bytes = super::summary::estimate_frame_bytes(&frame);
                        if !engine.charge(bytes) {
                            // Keep previously admitted callees and paths. Only this
                            // refused frame uses an anchor; continue to other callees.
                            let anchor = engine.frame(
                                procedure,
                                event_index,
                                usize::MAX,
                                level + 1,
                                entered,
                                callee.bindings.clone(),
                                facts.opens.clone(),
                            );
                            let anchor_bytes = super::summary::estimate_frame_bytes(&anchor);
                            if engine.charge(anchor_bytes) {
                                children.push(Cursor {
                                    tail: Some(std::rc::Rc::new(FrameNode {
                                        parent: cursor.tail.clone(),
                                        frame: anchor,
                                        refund: &refund,
                                        bytes: anchor_bytes,
                                    })),
                                    level: level + 1,
                                    procedure: entered,
                                });
                            } else {
                                engine.skipped.borrow_mut().push(format!(
                                    "guarded-paths skipped caller frame ({:?}, {:?}): its anchor did not fit resident memory",
                                    frame.call.call_site.file, frame.call.call_site.range));
                            }
                            continue;
                        }
                        engine.states += 1;
                        children.push(Cursor {
                            tail: Some(std::rc::Rc::new(FrameNode {
                                parent: cursor.tail.clone(),
                                frame,
                                refund: &refund,
                                bytes,
                            })),
                            level: level + 1,
                            procedure: entered,
                        });
                    }
                }
            }
        }
        // The stack pops the last pushed; reverse to keep discovery order.
        stack.extend(children.into_iter().rev());
    }
    drafts
}

/// Where a matched return resumes the caller.
enum Resumption<'r> {
    Resumes {
        continuation: &'r GuardedPathContinuation,
        gap: Option<&'r str>,
    },
    /// The projection proves the caller is never resumed by this exit.
    Never,
    Unresolved(String),
}

fn resumption<'r>(
    projected: &'r ProjectedReturn,
    resume: Option<&'r GuardedPathContinuation>,
) -> Resumption<'r> {
    match (projected, resume) {
        (ProjectedReturn::Edge { gap }, Some(continuation)) => Resumption::Resumes {
            continuation,
            gap: gap.as_deref(),
        },
        (ProjectedReturn::Edge { .. }, None) => {
            Resumption::Unresolved("the caller has no continuation point for this exit".to_owned())
        }
        (ProjectedReturn::Never, _) => Resumption::Never,
        (ProjectedReturn::Unresolved(reason), _) => Resumption::Unresolved(reason.clone()),
    }
}

/// The incoming walk: every caller chain, combined with every path to every
/// selected event of the seed.
#[allow(clippy::too_many_arguments)]
pub(super) fn incoming_rows(
    engine: &mut Engine<'_, '_, '_>,
    cancel: &CancellationToken,
    chains: &[Chain],
    wanted: &dyn Fn(GuardedPathEventKind) -> bool,
    row_cap: usize,
) -> Vec<RowDraft> {
    let mut drafts: Vec<RowDraft> = Vec::new();
    if engine.try_summary(0).is_none() {
        return drafts;
    }
    let seed_events: Vec<usize> = engine
        .summary(0)
        .events
        .iter()
        .enumerate()
        .filter(|(_, event)| wanted(event.kind) && event.detail.is_some())
        .map(|(index, _)| index)
        .collect();
    let mut cancelled = false;
    'chains: for chain in chains {
        if engine.stop_on_cancel(cancel) || drafts.len() >= row_cap {
            break;
        }
        if !chain
            .edges
            .iter()
            .all(|edge| engine.analyzed(edge.caller) && engine.analyzed(edge.callee))
        {
            continue;
        }
        // The call event that enters the next frame, in every caller.
        let call_events: Vec<Option<usize>> = chain
            .edges
            .iter()
            .map(|edge| {
                engine.summaries[edge.caller].as_ref().and_then(|summary| {
                    summary.events.iter().position(|event| {
                        event.kind == GuardedPathEventKind::Call
                            && event.call_site == Some(edge.site)
                            && event.detail.is_some()
                    })
                })
            })
            .collect();
        let Some(call_events) = call_events.into_iter().collect::<Option<Vec<usize>>>() else {
            continue;
        };
        let pivot_edge: &CallerEdge = chain.edges.last().expect("a chain has at least one edge");
        let pivot_event = *call_events.last().expect("a chain has at least one edge");
        let pivot = engine
            .detail(pivot_edge.caller, pivot_event)
            .site
            .clone()
            .expect("a call event has its site");
        for seed_event in &seed_events {
            if engine.stop_on_cancel(cancel) || drafts.len() >= row_cap {
                break 'chains;
            }
            let seed_paths = engine.path_count(0, *seed_event);
            let counts: Vec<usize> = chain
                .edges
                .iter()
                .zip(&call_events)
                .map(|(edge, event)| engine.path_count(edge.caller, *event))
                .collect();
            if seed_paths == 0 || counts.contains(&0) {
                continue;
            }
            // How the seed's exit resumes the caller, when the event leaves
            // the seed immediately.
            let resumed = engine.detail(0, *seed_event).exit_after.map(|exit| {
                let returns = pivot_edge.returns.as_ref();
                let resume = engine
                    .detail(pivot_edge.caller, pivot_event)
                    .resumes
                    .as_ref();
                match (exit, returns) {
                    (ReturnTransferKind::Normal, Some(returns)) => resumption(
                        &returns.normal,
                        resume.and_then(|(normal, _)| normal.as_ref()),
                    ),
                    (ReturnTransferKind::Exceptional, Some(returns)) => resumption(
                        &returns.exceptional,
                        resume.and_then(|(_, exceptional)| exceptional.as_ref()),
                    ),
                    (_, None) => Resumption::Unresolved(
                        "the pivot's matched return was not projected".to_owned(),
                    ),
                }
            });
            // Odometer over the path choice of every caller frame and the
            // event's own path.
            let mut digits = vec![0usize; counts.len() + 1];
            let mut limits = counts.clone();
            limits.push(seed_paths);
            loop {
                if cancel.is_cancelled() {
                    cancelled = true;
                    break 'chains;
                }
                if drafts.len() >= row_cap {
                    break 'chains;
                }
                let frames: Vec<FrameRef> = chain
                    .edges
                    .iter()
                    .enumerate()
                    .map(|(position, edge)| {
                        engine.frame(
                            edge.caller,
                            call_events[position],
                            digits[position],
                            position + 1,
                            edge.callee,
                            edge.bindings.clone(),
                            Vec::new(),
                        )
                    })
                    .collect();
                let frame_refs: Vec<&FrameRef> = frames.iter().collect();
                let mut draft = engine.compose(
                    &frame_refs,
                    0,
                    chain.edges[0].caller,
                    GuardedPathDirection::Incoming,
                    (
                        0,
                        *seed_event,
                        *digits.last().expect("digits include the event"),
                    ),
                    Some(pivot.clone()),
                );
                let (file, range) = (draft.row.event.file.clone(), draft.row.event.range);
                for (kind, detail) in &chain.opens {
                    push_open(
                        &mut draft.row.open,
                        *kind,
                        detail.clone(),
                        file.clone(),
                        range,
                    );
                }
                if let Some(resumption) = &resumed {
                    match resumption {
                        Resumption::Resumes { continuation, gap } => {
                            let mut continuation = (*continuation).clone();
                            continuation.complete = continuation.complete && gap.is_none();
                            if !continuation.complete {
                                let reason = gap
                                    .map(str::to_owned)
                                    .or_else(|| continuation.detail.clone())
                                    .unwrap_or_else(|| {
                                        "the matched return's caller continuation is incomplete"
                                            .to_owned()
                                    });
                                push_open(
                                    &mut draft.row.open,
                                    GuardedPathOpenKind::UnresolvedContinuation,
                                    reason,
                                    file.clone(),
                                    range,
                                );
                            }
                            draft.row.continuation = continuation;
                        }
                        Resumption::Never => {
                            draft.row.continuation = GuardedPathContinuation {
                                kind: GuardedPathContinuationKind::Diverges,
                                file: file.clone(),
                                range,
                                complete: true,
                                detail: Some(
                                    "the call never resumes the caller on this exit".to_owned(),
                                ),
                            };
                        }
                        Resumption::Unresolved(detail) => {
                            draft.row.continuation.complete = false;
                            draft.row.continuation.detail = Some(detail.clone());
                            push_open(
                                &mut draft.row.open,
                                GuardedPathOpenKind::UnresolvedContinuation,
                                detail.clone(),
                                file.clone(),
                                range,
                            );
                        }
                    }
                }
                draft.row.complete = draft.row.open.is_empty() && draft.row.continuation.complete;
                let mut anchor = engine.compose(
                    &frame_refs,
                    0,
                    chain.edges[0].caller,
                    GuardedPathDirection::Incoming,
                    (0, *seed_event, usize::MAX),
                    Some(pivot.clone()),
                );
                anchor.row.continuation = draft.row.continuation.clone();
                for open in draft
                    .row
                    .open
                    .iter()
                    .filter(|o| o.kind == GuardedPathOpenKind::UnresolvedContinuation)
                {
                    push_open(
                        &mut anchor.row.open,
                        open.kind,
                        open.detail.clone(),
                        open.file.clone(),
                        open.range,
                    );
                }
                if !engine.retain(&mut drafts, draft, anchor) {
                    break;
                }
                // Advance the odometer.
                let mut position = digits.len();
                let mut advanced = false;
                while position > 0 {
                    position -= 1;
                    digits[position] += 1;
                    if digits[position] < limits[position] {
                        advanced = true;
                        break;
                    }
                    digits[position] = 0;
                }
                if !advanced {
                    break;
                }
            }
        }
    }
    if cancelled {
        engine.truncation = Truncation::Cancelled;
    }
    drafts
}

#[cfg(test)]
mod ordinal_tests {
    use super::*;
    use crate::structural::search::tests::inline_project::InlineTestProject;
    #[test]
    fn omitted_predecessors_are_unioned_across_frames() {
        let parts = |items: &[&str], file: &str| PathParts {
            payload: None,
            effects: None,
            oracle_segment: None,
            collapsed_branches: Vec::new(),
            guards: Vec::new(),
            non_constant_guards: 0,
            anchor: false,
            feasibility: GuardedPathFeasibility::ConstantProven,
            prior: Vec::new(),
            may_prior: Vec::new(),
            loops: Vec::new(),
            held: Vec::new(),
            omitted: items
                .iter()
                .map(|item| (Some(file.to_owned()), (*item).to_owned()))
                .collect(),
            omitted_open: Some((Some(file.to_owned()), None)),
            guarded_match: Vec::new(),
            open: vec![GuardedPathOpenFrontier {
                kind: GuardedPathOpenKind::OmittedPredecessorOpen,
                detail: format!("macro at {file} may raise"),
                file: Some(file.to_owned()),
                range: None,
            }],
            alternatives: Vec::new(),
            route_count: 1,
            identity: Vec::new(),
        };
        let mut open = Vec::new();
        let mut omitted = Vec::new();
        let mut location = None;
        let mut guarded_match = Vec::new();
        let mut guarded_location = None;
        merge_part_opens(
            &mut open,
            &mut omitted,
            &mut location,
            &mut guarded_match,
            &mut guarded_location,
            &parts(&["b", "a"], "z.rs"),
        );
        merge_part_opens(
            &mut open,
            &mut omitted,
            &mut location,
            &mut guarded_match,
            &mut guarded_location,
            &parts(&["c", "a"], "a.rs"),
        );
        finish_omitted_opens(&mut open, omitted, location);
        // Both macro-specific opens pass through; only one aggregate is built.
        assert_eq!(open.len(), 3);
        assert_eq!(open[0].detail, "macro at a.rs may raise");
        assert_eq!(open[1].detail, "macro at z.rs may raise");
        assert_eq!(open[2].file.as_deref(), Some("a.rs"));
        assert_eq!(
            open[2].detail,
            "predecessors with unmodeled expansion reach the event: [(Some(\"a.rs\"), \"a\"), (Some(\"a.rs\"), \"c\"), (Some(\"z.rs\"), \"a\"), (Some(\"z.rs\"), \"b\")]"
        );
    }

    #[test]
    fn guarded_match_details_are_sorted_and_deduplicated() {
        let range = |line| CodeQueryRange {
            start_line: line,
            start_column: 0,
            end_line: line,
            end_column: 1,
        };
        let mut open = Vec::new();
        finish_guarded_match_opens(
            &mut open,
            vec![
                (Some("b.rs".to_owned()), range(1)),
                (Some("a.rs".to_owned()), range(3)),
                (Some("a.rs".to_owned()), range(1)),
                (Some("a.rs".to_owned()), range(3)),
            ],
            Some((None, None)),
        );
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, GuardedPathOpenKind::GuardedMatchDispatchOpen);
        assert_eq!(
            open[0].detail,
            format!(
                "earlier match arms {:?} have `if` guards, so their patterns may match without being selected",
                vec![
                    (Some("a.rs".to_owned()), range(1)),
                    (Some("a.rs".to_owned()), range(3)),
                    (Some("b.rs".to_owned()), range(1)),
                ]
            )
        );
    }

    #[test]
    fn guarded_paths_same_point_effects_have_independent_rollback() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() { hit(); }")
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(
            r#"(guarded-paths :event call :depth 0 (procedure-of (function :name "f")))"#,
        )
        .unwrap();
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        let base = response
            .result()
            .unwrap()
            .results
            .iter()
            .find_map(|item| match &item.value {
                CodeQueryResultValue::GuardedPath { value } => Some((**value).clone()),
                _ => None,
            })
            .unwrap();
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() {}")
            .build();
        let workspace = project.workspace_analyzer(crate::analyzer::AnalyzerConfig::default());
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let account = super::super::super::semantic::GuardedPathsResidentAccount::new(&mut context);
        let engine = Engine::new(&account, Vec::new(), 0, Truncation::None);
        let draft = |ordinal| {
            let mut row = base.clone();
            if ordinal == 1 {
                row.event.kind = GuardedPathEventKind::Return;
            }
            RowDraft {
                row,
                event_location: None,
                sort_key: Vec::new(),
                event_ordinal: (0, ordinal),
            }
        };
        let mut rows = Vec::new();
        assert!(engine.retain(&mut rows, draft(0), draft(0)));
        assert!(engine.retain(&mut rows, draft(1), draft(1)));
        super::super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.set(0));
        assert!(!engine.retain(&mut rows, draft(0), draft(0)));
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().any(|row| row.event_ordinal == (0, 1)));
        super::super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.set(usize::MAX));
    }
}
