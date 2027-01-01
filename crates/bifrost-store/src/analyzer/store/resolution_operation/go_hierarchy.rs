//! Selected, query-local Go hierarchy support.
//!
//! A declaration's local support is separate from the completeness of an
//! ancestor or descendant enumeration. The latter can depend on other files.
use super::*;
use crate::analyzer::resolution::{
    DeferredMemberOwnerLookupName, GoMethodSatisfaction, LoweredDeferredMemberOwner,
    ResolutionBatchMetrics, SelectedTypedRow, TypedFactPageVisitor, TypedFactRequest,
};
use crate::analyzer::store::resolution::TypedFactRelation;
use brokk_bifrost_core::analyzer::resolution_facts::{ResolutionGapKind, ResolutionMemberKind};
use rusqlite::{OptionalExtension, params};

#[derive(Clone, Copy, Debug)]
enum GoHierarchyStopCause {
    Cancelled,
    BudgetExceeded,
    SessionUnavailable,
}

#[derive(Debug)]
enum GoHierarchyExit {
    Stopped(GoHierarchyStopCause),
    Store(StoreError),
}

impl From<StoreError> for GoHierarchyExit {
    fn from(error: StoreError) -> Self {
        Self::Store(error)
    }
}

impl From<rusqlite::Error> for GoHierarchyExit {
    fn from(error: rusqlite::Error) -> Self {
        Self::Store(error.into())
    }
}

type GoHierarchyWalkResult<T> = std::result::Result<T, GoHierarchyExit>;

const GO_LOCAL_ALIAS_GAP: &str = "local type alias coverage is incomplete";

type GoMountFlags = std::cell::RefCell<std::collections::HashMap<u32, bool>>;

struct GoHierarchyWalk<'a> {
    has_local_alias: GoMountFlags,
    has_non_file_type: GoMountFlags,
    cancellation: &'a CancellationToken,
    session: &'a ResolutionSession,
    complete_mount_alias_heads:
        std::cell::RefCell<std::collections::HashMap<u32, std::rc::Rc<GoMountAliasHeads>>>,
    complete_underlying_by_spelling: std::cell::RefCell<
        std::collections::HashMap<String, std::rc::Rc<GoSpellingUnderlyingCopies>>,
    >,
    complete_alias_by_spelling:
        std::cell::RefCell<std::collections::HashMap<String, std::rc::Rc<GoSpellingAliasTargets>>>,
    alias_terminals: std::cell::RefCell<
        std::collections::HashMap<SemanticId, std::result::Result<GoAliasTerminal, &'static str>>,
    >,
    alias_decl_steps: std::cell::RefCell<
        std::collections::HashMap<SemanticId, std::result::Result<GoAliasDeclStep, &'static str>>,
    >,
    alias_ref_bindings:
        std::cell::RefCell<std::collections::HashMap<SemanticId, GoHierarchyReferenceBinding>>,
}

impl<'a> GoHierarchyWalk<'a> {
    fn new(cancellation: &'a CancellationToken, session: &'a ResolutionSession) -> Self {
        Self {
            cancellation,
            session,
            has_local_alias: GoMountFlags::default(),
            has_non_file_type: GoMountFlags::default(),
            complete_mount_alias_heads: std::cell::RefCell::new(std::collections::HashMap::new()),
            complete_underlying_by_spelling: std::cell::RefCell::new(
                std::collections::HashMap::new(),
            ),
            complete_alias_by_spelling: std::cell::RefCell::new(std::collections::HashMap::new()),
            alias_terminals: std::cell::RefCell::new(std::collections::HashMap::new()),
            alias_decl_steps: std::cell::RefCell::new(std::collections::HashMap::new()),
            alias_ref_bindings: std::cell::RefCell::new(std::collections::HashMap::new()),
        }
    }
}

impl GoHierarchyWalk<'_> {
    fn stop_cause(&self) -> GoHierarchyStopCause {
        match self.session.current_stop() {
            Some(BoundedResolution::Exceeded { .. }) => GoHierarchyStopCause::BudgetExceeded,
            Some(BoundedResolution::Unavailable { .. }) => GoHierarchyStopCause::SessionUnavailable,
            _ => GoHierarchyStopCause::Cancelled,
        }
    }

    fn check(&self) -> GoHierarchyWalkResult<()> {
        if self.session.is_stopped()
            || self.cancellation.is_cancelled()
            || self.cancellation.soft_deadline_passed()
            || !self.session.observe_cancellation()
        {
            Err(GoHierarchyExit::Stopped(self.stop_cause()))
        } else {
            Ok(())
        }
    }

    fn step(&self) -> GoHierarchyWalkResult<()> {
        self.check()?;
        if self.session.scope_steps(1) {
            Ok(())
        } else {
            Err(GoHierarchyExit::Stopped(self.stop_cause()))
        }
    }

    fn finish_visit(
        &self,
        callback_stopped: bool,
        outcome: &crate::analyzer::resolution::TypedFactReadOutcome,
    ) -> GoHierarchyWalkResult<()> {
        if callback_stopped || !outcome.is_exhausted() {
            return Err(GoHierarchyExit::Stopped(self.stop_cause()));
        }
        self.check()
    }
}

/// No caller mount is supplied, so an ignored role would admit every
/// unrelated ignored file in the context (#23564).
fn go_hierarchy_excluded_caller(role: &str) -> Option<&'static str> {
    (role == "ignored").then_some("Go hierarchy caller is excluded by the selected build")
}

fn go_token_stopped(cancellation: &CancellationToken) -> bool {
    cancellation.is_cancelled() || cancellation.soft_deadline_passed()
}

#[doc(hidden)]
pub const GO_HIERARCHY_TERMINAL_STOP_REASON: &str = "Go hierarchy traversal stopped";

#[doc(hidden)]
pub fn go_hierarchy_reasons_have_terminal_stop(reasons: &[&str]) -> bool {
    reasons.contains(&GO_HIERARCHY_TERMINAL_STOP_REASON)
}

#[derive(Clone, Copy, Debug)]
enum GoHierarchyForwardUnavailable {
    ImportContext,
    ForwardAdmission,
}

#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Default)]
struct GoPointPostReadCancelState {
    remaining: usize,
    fired: bool,
    uniqueness_steps_after_stop: usize,
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static GO_POINT_POST_READ_CANCEL: std::cell::Cell<GoPointPostReadCancelState> =
        const { std::cell::Cell::new(GoPointPostReadCancelState { remaining: 0, fired: false, uniqueness_steps_after_stop: 0 }) };
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoPointPostReadCancelProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoPointPostReadCancelProbe {
    pub fn arm() -> Self {
        Self::arm_nth(1)
    }
    pub fn arm_nth(nth: usize) -> Self {
        assert!(nth > 0, "post-read cancel probe step must be positive");
        GO_POINT_POST_READ_CANCEL.with(|state| {
            state.set(GoPointPostReadCancelState {
                remaining: nth,
                fired: false,
                uniqueness_steps_after_stop: 0,
            })
        });
        Self(std::marker::PhantomData)
    }
    pub fn fired(&self) -> bool {
        GO_POINT_POST_READ_CANCEL.with(|state| state.get().fired)
    }
    pub fn uniqueness_steps_after_stop(&self) -> usize {
        GO_POINT_POST_READ_CANCEL.with(|state| state.get().uniqueness_steps_after_stop)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoPointPostReadCancelProbe {
    fn drop(&mut self) {
        GO_POINT_POST_READ_CANCEL.with(|state| state.set(GoPointPostReadCancelState::default()));
    }
}

type GoHierarchyReferenceBinding = std::result::Result<
    (
        SemanticId,
        Option<crate::analyzer::resolution::UniverseEntry>,
    ),
    &'static str,
>;

#[cfg(any(test, feature = "test-support"))]
mod walk_stop_probe {
    use super::*;
    use std::cell::RefCell;
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Point {
        Spelling,
        Buffered,
        Discovery,
        Reference,
    }
    #[derive(Default, Clone, Copy, Debug)]
    pub struct State {
        pub point: Option<Point>,
        pub stop_steps: Option<usize>,
        pub pages: usize,
        pub nominations: usize,
        pub closures: usize,
        pub buffered: usize,
        pub clean_discovery: bool,
        pub stop_after_reference: usize,
        pub references: usize,
        pub support_after_stop: usize,
    }
    thread_local! { static STATE: RefCell<State> = RefCell::new(State::default()); }
    pub fn arm(point: Point) {
        STATE.with(|state| {
            *state.borrow_mut() = State {
                point: Some(point),
                ..State::default()
            }
        });
    }
    pub fn page() {
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.point.is_some() {
                state.pages += 1;
            }
        });
    }
    pub fn nomination() {
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.point.is_some() {
                state.nominations += 1;
            }
        });
    }
    pub fn closure() {
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.point.is_some() {
                state.closures += 1;
            }
        });
    }
    pub fn stop(point: Point, session: &ResolutionSession, buffered: usize, clean: bool) {
        STATE.with(|state| { let mut state = state.borrow_mut(); if state.point == Some(point) && state.stop_steps.is_none() { state.buffered = buffered; state.clean_discovery = clean; state.stop_steps = Some(session.scope_step_calls()); session.mark_exceeded(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork); } });
    }
    pub fn after_reference_resolution(session: &ResolutionSession) {
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.point == Some(Point::Reference) {
                state.references += 1;
                if state.references == state.stop_after_reference {
                    state.stop_steps = Some(session.scope_step_calls());
                    session.mark_exceeded(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork);
                }
            }
        });
    }
    pub fn support_sql() {
        STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.point == Some(Point::Reference) && state.stop_steps.is_some() {
                state.support_after_stop += 1;
            }
        });
    }
    pub fn arm_reference(n: usize) {
        arm(Point::Reference);
        STATE.with(|state| state.borrow_mut().stop_after_reference = n);
    }
    pub fn snapshot() -> State {
        STATE.with(|state| *state.borrow())
    }
    pub fn clear() {
        STATE.with(|state| *state.borrow_mut() = State::default());
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub use walk_stop_probe::Point as GoHierarchyWalkProbePoint;

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoHierarchyWalkStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoHierarchyWalkStopProbe {
    pub fn arm(point: GoHierarchyWalkProbePoint) -> Self {
        walk_stop_probe::arm(point);
        Self(std::marker::PhantomData)
    }
    pub fn arm_after_reference(n: usize) -> Self {
        assert!(n > 0);
        walk_stop_probe::arm_reference(n);
        Self(std::marker::PhantomData)
    }
    pub fn support_sql_after_stop(&self) -> usize {
        walk_stop_probe::snapshot().support_after_stop
    }
    pub fn evidence(&self) -> (Option<usize>, usize, usize, usize, usize, bool) {
        let s = walk_stop_probe::snapshot();
        (
            s.stop_steps,
            s.pages,
            s.nominations,
            s.closures,
            s.buffered,
            s.clean_discovery,
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoHierarchyWalkStopProbe {
    fn drop(&mut self) {
        walk_stop_probe::clear();
    }
}

#[cfg(any(test, feature = "test-support"))]
mod forward_satisfaction_stop_probe {
    use super::*;
    use std::cell::Cell;
    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static STEPS: Cell<Option<usize>> = const { Cell::new(None) };
    }
    pub(super) fn arm() {
        assert!(!ARMED.replace(true));
        STEPS.set(None);
    }
    pub(super) fn fire(session: &ResolutionSession) {
        if ARMED.replace(false) {
            session.mark_exceeded(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork);
            STEPS.set(Some(session.scope_step_calls()));
        }
    }
    pub(super) fn steps() -> Option<usize> {
        STEPS.get()
    }
    pub(super) fn clear() {
        ARMED.set(false);
        STEPS.set(None);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoForwardSatisfactionStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoForwardSatisfactionStopProbe {
    pub fn arm() -> Self {
        forward_satisfaction_stop_probe::arm();
        Self(std::marker::PhantomData)
    }
    pub fn scope_steps_at_stop(&self) -> Option<usize> {
        forward_satisfaction_stop_probe::steps()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoForwardSatisfactionStopProbe {
    fn drop(&mut self) {
        let fired = self.scope_steps_at_stop().is_some();
        forward_satisfaction_stop_probe::clear();
        if !std::thread::panicking() {
            assert!(fired, "forward satisfaction probe was not consumed");
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod inventory_stop_probe {
    use super::*;
    use std::cell::Cell;
    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static STEPS: Cell<Option<usize>> = const { Cell::new(None) };
    }
    pub(super) fn arm() {
        assert!(!ARMED.replace(true));
        STEPS.set(None);
    }
    pub(super) fn fire(session: &ResolutionSession) -> bool {
        if ARMED.replace(false) {
            STEPS.set(Some(session.scope_step_calls()));
            true
        } else {
            false
        }
    }
    pub(super) fn steps() -> Option<usize> {
        STEPS.get()
    }
    pub(super) fn clear() {
        ARMED.set(false);
        STEPS.set(None);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoHierarchyInventoryStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoHierarchyInventoryStopProbe {
    pub fn arm() -> Self {
        inventory_stop_probe::arm();
        Self(std::marker::PhantomData)
    }
    pub fn scope_steps_at_stop(&self) -> Option<usize> {
        inventory_stop_probe::steps()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoHierarchyInventoryStopProbe {
    fn drop(&mut self) {
        let fired = self.scope_steps_at_stop().is_some();
        inventory_stop_probe::clear();
        if !std::thread::panicking() {
            assert!(fired, "inventory stop probe was not consumed");
        }
    }
}

pub(in crate::analyzer::store) fn go_rarest_method_lookup(
    connection: &rusqlite::Connection,
    context_id: i64,
    keys: &[crate::analyzer::store::resolution_typed::GoLookupReadKey],
    cancellation: &CancellationToken,
    session: &ResolutionSession,
) -> Result<(Option<SemanticId>, bool)> {
    let mut rarest = None;
    let walk = GoHierarchyWalk::new(cancellation, session);
    for key in keys {
        if walk.step().is_err() {
            return Ok((rarest.map(|(_, name)| name), true));
        }
        let count: i64 = match key.identity_id {
            Some(identity) => connection
                .prepare_cached(GO_METHOD_LOOKUP_COUNT_SQL.as_str())?
                .query_row(params![identity, context_id], |row| row.get(0))?,
            None => 0,
        };
        let candidate = (count, key.name);
        if rarest.is_none_or(|current| candidate < current) {
            rarest = Some(candidate);
        }
    }
    Ok((rarest.map(|(_, name)| name), false))
}

/// Whether a nominated blob holds an interface method named `name` that has
/// no declaring interface identity. `excluded` is the queried method's own
/// definition key when the nomination is its blob: a method is never its own
/// competitor, so an unprojected subject does not open its own forward family.
fn go_interface_method_unbound(
    connection: &rusqlite::Connection,
    blob_id: i64,
    name: &str,
    owners: &[u32],
    excluded: Option<u32>,
) -> Result<bool> {
    // With no declaring owner in the blob, the nominated method is either the
    // excluded subject itself or another unprojected method, which the query
    // below finds. Without an exclusion an ownerless nomination is unbound.
    if owners.is_empty() && excluded.is_none() {
        return Ok(true);
    }
    Ok(connection
        .prepare_cached(GO_UNPROJECTED_INTERFACE_METHOD_SQL.as_str())?
        .query_row(params![blob_id, name, excluded], |row| {
            row.get::<_, bool>(0)
        })?)
}

#[cfg(any(test, feature = "test-support"))]
mod embedding_discovery_probe {
    use super::SemanticId;
    use std::cell::RefCell;
    thread_local! { static COUNTS: RefCell<Option<(usize, Vec<SemanticId>)>> = const { RefCell::new(None) }; static BATCHES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static LITERAL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    thread_local! { static PAGE_STOP: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) }; }
    thread_local! { static CANCEL_REFERENCE: RefCell<Option<(usize, brokk_bifrost_core::cancellation::CancellationToken)>> = const { RefCell::new(None) }; }
    thread_local! { static REFERENCE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    thread_local! { static CANCEL_UNDERLYING_ROLE: RefCell<Option<(usize, brokk_bifrost_core::cancellation::CancellationToken)>> = const { RefCell::new(None) }; }
    thread_local! { static CANCEL_FORWARD_ROLE: RefCell<Option<(usize, brokk_bifrost_core::cancellation::CancellationToken)>> = const { RefCell::new(None) }; }
    thread_local! { static UNDERLYING_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static UNDERLYING_TOTAL: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static UNDERLYING_OPEN_EMITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static LITERAL_ROWS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    thread_local! { static UNDERLYING_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static LITERAL_LIMIT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    thread_local! { static LITERAL_WORK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static ALIAS_NAMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static ALIAS_HEAD_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static ALIAS_DECL_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; static ALIAS_DECL_SQL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
    thread_local! { static CANCEL_ALIAS_HEAD: RefCell<Option<(usize, brokk_bifrost_core::cancellation::CancellationToken)>> = const { RefCell::new(None) }; }
    thread_local! { static CANCEL_ALIAS_DECL_STEP: RefCell<Option<(usize, brokk_bifrost_core::cancellation::CancellationToken)>> = const { RefCell::new(None) }; }
    pub(super) fn cancel_on_source_role(
        n: usize,
        token: brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        CANCEL_UNDERLYING_ROLE.with_borrow_mut(|slot| *slot = Some((n, token)));
    }
    pub(super) fn cancel_on_forward_role(
        n: usize,
        token: brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        CANCEL_FORWARD_ROLE.with_borrow_mut(|slot| *slot = Some((n, token)));
    }
    pub(super) fn source_role_read() {
        CANCEL_UNDERLYING_ROLE.with_borrow_mut(|slot| {
            if let Some((remaining, token)) = slot {
                *remaining -= 1;
                if *remaining == 0 {
                    token.cancel();
                    *slot = None;
                }
            }
        });
    }
    pub(super) fn forward_role_read() {
        CANCEL_FORWARD_ROLE.with_borrow_mut(|slot| {
            if let Some((remaining, token)) = slot {
                *remaining -= 1;
                if *remaining == 0 {
                    token.cancel();
                    *slot = None;
                }
            }
        });
    }
    pub(super) fn underlying_rows(rows: usize, limit: usize) {
        UNDERLYING_TOTAL.set(UNDERLYING_TOTAL.get() + rows);
        if rows > UNDERLYING_ROWS.get() {
            UNDERLYING_ROWS.set(rows);
            UNDERLYING_LIMIT.set(limit);
        }
    }
    pub(super) fn underlying_rows_count() -> usize {
        UNDERLYING_TOTAL.get()
    }
    pub(super) fn underlying_max_rows_count() -> usize {
        UNDERLYING_ROWS.get()
    }
    pub(super) fn underlying_limit_value() -> usize {
        UNDERLYING_LIMIT.get()
    }
    pub(super) fn underlying_open_emit() {
        UNDERLYING_OPEN_EMITS.set(UNDERLYING_OPEN_EMITS.get() + 1);
    }
    pub(super) fn underlying_open_emits() -> usize {
        UNDERLYING_OPEN_EMITS.get()
    }
    pub(super) fn literal_rows(rows: usize, limit: usize) {
        if rows > LITERAL_ROWS.get() {
            LITERAL_ROWS.set(rows);
            LITERAL_LIMIT.set(limit);
        }
    }
    pub(super) fn literal_rows_count() -> usize {
        LITERAL_ROWS.get()
    }
    pub(super) fn literal_limit_value() -> usize {
        LITERAL_LIMIT.get()
    }
    pub(super) fn literal_work(rows: usize) {
        LITERAL_WORK.set(LITERAL_WORK.get() + rows);
    }
    pub(super) fn literal_work_count() -> usize {
        LITERAL_WORK.get()
    }
    pub(super) fn cancel_on_alias_head(
        n: usize,
        token: brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        CANCEL_ALIAS_HEAD.with_borrow_mut(|slot| *slot = Some((n, token)));
    }
    pub(super) fn alias_head_read() {
        ALIAS_HEAD_READS.set(ALIAS_HEAD_READS.get() + 1);
        CANCEL_ALIAS_HEAD.with_borrow_mut(|slot| {
            if let Some((remaining, token)) = slot {
                *remaining -= 1;
                if *remaining == 0 {
                    token.cancel();
                    *slot = None;
                }
            }
        });
    }
    pub(super) fn alias_head_reads() -> usize {
        ALIAS_HEAD_READS.get()
    }
    pub(super) fn cancel_on_alias_decl_step(
        n: usize,
        token: brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        CANCEL_ALIAS_DECL_STEP.with_borrow_mut(|slot| *slot = Some((n, token)));
    }
    pub(super) fn alias_decl_step_read() {
        ALIAS_DECL_STEPS.set(ALIAS_DECL_STEPS.get() + 1);
        CANCEL_ALIAS_DECL_STEP.with_borrow_mut(|slot| {
            if let Some((remaining, token)) = slot {
                *remaining -= 1;
                if *remaining == 0 {
                    token.cancel();
                    *slot = None;
                }
            }
        });
    }
    pub(super) fn alias_decl_step_reads() -> usize {
        ALIAS_DECL_STEPS.get()
    }
    pub(super) fn alias_decl_step_sql_read() {
        ALIAS_DECL_SQL_READS.set(ALIAS_DECL_SQL_READS.get() + 1);
    }
    pub(super) fn alias_decl_step_sql_reads() -> usize {
        ALIAS_DECL_SQL_READS.get()
    }
    pub(super) fn alias_name(count: usize) {
        ALIAS_NAMES.set(count);
    }
    pub(super) fn alias_names() -> usize {
        ALIAS_NAMES.get()
    }
    pub(super) fn cancel_on_reference(
        n: usize,
        token: brokk_bifrost_core::cancellation::CancellationToken,
    ) {
        CANCEL_REFERENCE.with_borrow_mut(|slot| *slot = Some((n, token)));
    }
    pub(super) fn reference_read() {
        REFERENCE_READS.set(REFERENCE_READS.get() + 1);
        CANCEL_REFERENCE.with_borrow_mut(|slot| {
            if let Some((remaining, token)) = slot {
                *remaining -= 1;
                if *remaining == 0 {
                    token.cancel();
                    *slot = None;
                }
            }
        });
    }
    pub(super) fn reference_reads() -> usize {
        REFERENCE_READS.get()
    }
    pub(super) fn stop_on_page(page: usize) {
        PAGE_STOP.set(Some((page, 0)));
    }
    pub(super) fn page_stop() -> bool {
        PAGE_STOP.with(|state| match state.get() {
            Some((target, seen)) => {
                state.set(Some((target, seen + 1)));
                seen + 1 == target
            }
            None => false,
        })
    }
    pub(super) fn page_limit() -> Option<usize> {
        PAGE_STOP.get().map(|_| 1)
    }
    pub(super) fn pages() -> usize {
        PAGE_STOP.get().map_or(0, |(_, seen)| seen)
    }
    pub(super) fn batch() {
        BATCHES.set(BATCHES.get() + 1);
    }
    pub(super) fn batches() -> usize {
        BATCHES.get()
    }
    pub(super) fn literal_read() {
        LITERAL_READS.set(LITERAL_READS.get() + 1);
    }
    pub(super) fn literal_reads() -> usize {
        LITERAL_READS.get()
    }
    pub(super) fn coverage() {
        COUNTS.with_borrow_mut(|c| {
            if let Some((n, _)) = c {
                *n += 1;
            }
        });
    }
    pub(super) fn target(id: SemanticId) {
        COUNTS.with_borrow_mut(|c| {
            if let Some((_, targets)) = c {
                targets.push(id);
            }
        });
    }
    pub(super) fn arm() {
        BATCHES.set(0);
        LITERAL_READS.set(0);
        UNDERLYING_ROWS.set(0);
        UNDERLYING_TOTAL.set(0);
        UNDERLYING_OPEN_EMITS.set(0);
        LITERAL_ROWS.set(0);
        UNDERLYING_LIMIT.set(0);
        LITERAL_LIMIT.set(0);
        LITERAL_WORK.set(0);
        ALIAS_NAMES.set(0);
        ALIAS_HEAD_READS.set(0);
        ALIAS_DECL_STEPS.set(0);
        ALIAS_DECL_SQL_READS.set(0);
        REFERENCE_READS.set(0);
        COUNTS.with_borrow_mut(|c| {
            assert!(c.is_none());
            *c = Some((0, Vec::new()));
        });
    }
    pub(super) fn snapshot() -> (usize, Vec<SemanticId>) {
        COUNTS.with_borrow(|c| c.as_ref().expect("armed probe").clone())
    }
    pub(super) fn clear() {
        COUNTS.with_borrow_mut(|c| *c = None);
        CANCEL_REFERENCE.with_borrow_mut(|slot| *slot = None);
        CANCEL_UNDERLYING_ROLE.with_borrow_mut(|slot| *slot = None);
        CANCEL_FORWARD_ROLE.with_borrow_mut(|slot| *slot = None);
        CANCEL_ALIAS_HEAD.with_borrow_mut(|slot| *slot = None);
        PAGE_STOP.set(None);
    }
}
#[cfg(any(test, feature = "test-support"))]
pub struct GoEmbeddingDiscoveryProbe(std::marker::PhantomData<std::rc::Rc<()>>);
#[cfg(any(test, feature = "test-support"))]
impl GoEmbeddingDiscoveryProbe {
    pub fn arm() -> Self {
        embedding_discovery_probe::arm();
        Self(std::marker::PhantomData)
    }
    pub fn snapshot(&self) -> (usize, Vec<SemanticId>) {
        embedding_discovery_probe::snapshot()
    }
    pub fn batches(&self) -> usize {
        embedding_discovery_probe::batches()
    }
    pub fn literal_reads(&self) -> usize {
        embedding_discovery_probe::literal_reads()
    }
    pub fn stop_on_underlying_page(&self, page: usize) {
        assert!(page > 0);
        embedding_discovery_probe::stop_on_page(page);
    }
    pub fn underlying_pages(&self) -> usize {
        embedding_discovery_probe::pages()
    }
    pub fn cancel_on_reference(&self, n: usize, token: &CancellationToken) {
        assert!(n > 0);
        embedding_discovery_probe::cancel_on_reference(n, token.clone());
    }
    pub fn reference_reads(&self) -> usize {
        embedding_discovery_probe::reference_reads()
    }
    pub fn cancel_on_source_role(&self, n: usize, token: &CancellationToken) {
        assert!(n > 0);
        embedding_discovery_probe::cancel_on_source_role(n, token.clone());
    }
    pub fn cancel_on_forward_role(&self, n: usize, token: &CancellationToken) {
        assert!(n > 0);
        embedding_discovery_probe::cancel_on_forward_role(n, token.clone());
    }
    pub fn underlying_rows(&self) -> usize {
        embedding_discovery_probe::underlying_rows_count()
    }
    pub fn underlying_max_rows(&self) -> usize {
        embedding_discovery_probe::underlying_max_rows_count()
    }
    pub fn underlying_open_emits(&self) -> usize {
        embedding_discovery_probe::underlying_open_emits()
    }
    pub fn literal_rows(&self) -> usize {
        embedding_discovery_probe::literal_rows_count()
    }
    pub fn underlying_limit(&self) -> usize {
        embedding_discovery_probe::underlying_limit_value()
    }
    pub fn literal_limit(&self) -> usize {
        embedding_discovery_probe::literal_limit_value()
    }
    pub fn literal_work(&self) -> usize {
        embedding_discovery_probe::literal_work_count()
    }
    pub fn alias_names(&self) -> usize {
        embedding_discovery_probe::alias_names()
    }
    pub fn alias_head_reads(&self) -> usize {
        embedding_discovery_probe::alias_head_reads()
    }
    pub fn alias_decl_step_reads(&self) -> usize {
        embedding_discovery_probe::alias_decl_step_reads()
    }
    pub fn alias_decl_step_sql_reads(&self) -> usize {
        embedding_discovery_probe::alias_decl_step_sql_reads()
    }
    pub fn cancel_on_alias_head(&self, n: usize, token: &CancellationToken) {
        assert!(n > 0);
        embedding_discovery_probe::cancel_on_alias_head(n, token.clone());
    }
    pub fn cancel_on_alias_decl_step(&self, n: usize, token: &CancellationToken) {
        assert!(n > 0);
        embedding_discovery_probe::cancel_on_alias_decl_step(n, token.clone());
    }
}
#[cfg(any(test, feature = "test-support"))]
impl Drop for GoEmbeddingDiscoveryProbe {
    fn drop(&mut self) {
        embedding_discovery_probe::clear();
    }
}

#[cfg(any(test, feature = "test-support"))]
mod strict_positive_stop_probe {
    use super::*;
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static REMAINING: Cell<usize> = const { Cell::new(1) };
        static MATCH_SELECTION: Cell<Option<(SemanticId, SemanticId)>> = const { Cell::new(None) };
        static FIRED: Cell<Option<ReceiverBudgetLimit>> = const { Cell::new(None) };
        static SCOPE_STEPS: Cell<Option<usize>> = const { Cell::new(None) };
        static CANCEL: std::cell::RefCell<Option<CancellationToken>> = const { std::cell::RefCell::new(None) };
    }

    pub(super) fn fire(
        kind: Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
        result: &crate::analyzer::resolution::fact_resolution::go_methods::GoTypeSatisfaction,
        session: &ResolutionSession,
    ) {
        if matches!(
            kind,
            Some(
                crate::analyzer::resolution::GoMemberDeclarationKind::Struct { .. }
                    | crate::analyzer::resolution::GoMemberDeclarationKind::Defined
            )
        ) && MATCH_SELECTION
            .get()
            .is_none_or(|selection| result.selections.contains(&selection))
            && ARMED.get()
            && {
                let remaining = REMAINING.get();
                REMAINING.set(remaining.saturating_sub(1));
                remaining == 1 && ARMED.replace(false)
            }
        {
            if let Some(token) = CANCEL.with(|slot| slot.borrow_mut().take()) {
                token.cancel();
            } else {
                session.mark_exceeded(
                    brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork,
                );
                let BoundedResolution::Exceeded { limit, .. } = session.finish(()) else {
                    panic!("strict positive probe did not latch a stop");
                };
                FIRED.set(Some(limit));
            }
            SCOPE_STEPS.set(Some(session.scope_step_calls()));
        }
    }

    pub(super) fn arm(selection: Option<(SemanticId, SemanticId)>) {
        assert!(!ARMED.replace(true), "strict positive probe already armed");
        MATCH_SELECTION.set(selection);
        REMAINING.set(1);
        FIRED.set(None);
        SCOPE_STEPS.set(None);
    }
    pub(super) fn arm_cancel(selection: (SemanticId, SemanticId), token: CancellationToken) {
        arm(Some(selection));
        CANCEL.with(|slot| *slot.borrow_mut() = Some(token));
    }
    pub(super) fn scope_steps() -> Option<usize> {
        SCOPE_STEPS.get()
    }
    pub(super) fn set_remaining(count: usize) {
        REMAINING.set(count);
    }
    pub(super) fn fired_limit() -> Option<ReceiverBudgetLimit> {
        FIRED.get()
    }
    pub(super) fn clear() {
        ARMED.set(false);
        MATCH_SELECTION.set(None);
        FIRED.set(None);
        SCOPE_STEPS.set(None);
        CANCEL.with(|slot| *slot.borrow_mut() = None);
    }
}

#[cfg(any(test, feature = "test-support"))]
pub struct GoStrictPositiveStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoStrictPositiveStopProbe {
    pub fn arm() -> Self {
        strict_positive_stop_probe::arm(None);
        Self(std::marker::PhantomData)
    }
    pub fn arm_after(positives: usize) -> Self {
        assert!(positives > 0);
        strict_positive_stop_probe::arm(None);
        strict_positive_stop_probe::set_remaining(positives);
        Self(std::marker::PhantomData)
    }
    pub fn arm_matching_selection(lookup: SemanticId, method: SemanticId) -> Self {
        strict_positive_stop_probe::arm(Some((lookup, method)));
        Self(std::marker::PhantomData)
    }
    pub fn fired_limit(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit> {
        strict_positive_stop_probe::fired_limit()
    }
    pub fn scope_steps_at_stop(&self) -> Option<usize> {
        strict_positive_stop_probe::scope_steps()
    }
    pub fn arm_matching_selection_cancellation(
        lookup: SemanticId,
        method: SemanticId,
        token: CancellationToken,
    ) -> Self {
        strict_positive_stop_probe::arm_cancel((lookup, method), token);
        Self(std::marker::PhantomData)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoStrictPositiveStopProbe {
    fn drop(&mut self) {
        let fired = self.scope_steps_at_stop().is_some();
        strict_positive_stop_probe::clear();
        if !std::thread::panicking() {
            assert!(fired, "strict positive probe was not consumed");
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod hierarchy_preparation_stop_probe {
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_core::analyzer::usages::resolution_session::{
        BoundedResolution, ResolutionSession,
    };
    use std::cell::Cell;

    thread_local! {
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static FIRED: Cell<Option<ReceiverBudgetLimit>> = const { Cell::new(None) };
    }

    pub(super) fn arm() {
        assert!(
            !ARMED.replace(true),
            "hierarchy preparation probe already armed"
        );
        FIRED.set(None);
    }
    pub(super) fn fire(session: &ResolutionSession) {
        if ARMED.replace(false) {
            session.mark_exceeded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork,
            );
            let BoundedResolution::Exceeded { limit, .. } = session.finish(()) else {
                panic!("hierarchy preparation probe did not latch a stop");
            };
            FIRED.set(Some(limit));
        }
    }
    pub(super) fn fired_limit() -> Option<ReceiverBudgetLimit> {
        FIRED.get()
    }
    pub(super) fn clear() {
        ARMED.set(false);
        FIRED.set(None);
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoHierarchyPreparationStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoHierarchyPreparationStopProbe {
    pub fn arm() -> Self {
        hierarchy_preparation_stop_probe::arm();
        Self(std::marker::PhantomData)
    }
    pub fn fired_limit(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit> {
        hierarchy_preparation_stop_probe::fired_limit()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoHierarchyPreparationStopProbe {
    fn drop(&mut self) {
        let unused = hierarchy_preparation_stop_probe::fired_limit().is_none();
        hierarchy_preparation_stop_probe::clear();
        if !std::thread::panicking() {
            assert!(!unused, "hierarchy preparation stop probe was not consumed");
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
mod forward_proof_stop_probe {
    use brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit;
    use brokk_bifrost_core::analyzer::usages::resolution_session::{
        BoundedResolution, ResolutionSession,
    };
    use std::cell::Cell;

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        static ARMED: Cell<bool> = const { Cell::new(false) };
        static FIRED: Cell<Option<ReceiverBudgetLimit>> = const { Cell::new(None) };
    }

    pub(super) fn arm() {
        ACTIVE.with(|active| {
            assert!(
                !active.replace(true),
                "forward proof stop probe guard already active"
            )
        });
        ARMED.with(|armed| {
            assert!(
                !armed.replace(true),
                "forward proof stop probe already armed"
            )
        });
        FIRED.set(None);
    }

    pub(super) fn fire_after_complete_embeddings(session: &ResolutionSession) {
        if ARMED.replace(false) {
            session.mark_exceeded(
                brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork,
            );
            let BoundedResolution::Exceeded { limit, .. } = session.finish(()) else {
                panic!("forward proof probe did not latch a budget stop");
            };
            FIRED.set(Some(limit));
        }
    }

    pub(super) fn fired_limit() -> Option<ReceiverBudgetLimit> {
        FIRED.get()
    }
    pub(super) fn clear() {
        ACTIVE.set(false);
        ARMED.set(false);
        FIRED.set(None);
    }
    pub(super) fn unused() -> bool {
        ARMED.get()
    }
}

#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct GoForwardProofStopProbe(std::marker::PhantomData<std::rc::Rc<()>>);

#[cfg(any(test, feature = "test-support"))]
impl GoForwardProofStopProbe {
    pub fn arm() -> Self {
        forward_proof_stop_probe::arm();
        Self(std::marker::PhantomData)
    }

    pub fn fired_limit(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit> {
        forward_proof_stop_probe::fired_limit()
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for GoForwardProofStopProbe {
    fn drop(&mut self) {
        let unused = forward_proof_stop_probe::unused();
        forward_proof_stop_probe::clear();
        if !std::thread::panicking() {
            assert!(!unused, "forward proof stop probe was not consumed");
        }
    }
}

pub use brokk_bifrost_resolution::operation::go::GoDirectSupertype;

pub use brokk_bifrost_resolution::operation::go::GoSupertypeOrigin;

/// Names are nomination seeds only. The selected satisfaction proof decides
/// membership, including receiver form and promoted-method shadowing.
// Materialize receiver chains once and use an uncorrelated membership query;
// this avoids traversing ordinary uses of the owner's type in peer files.
// View inputs are materialized per unit before joins; raw singleton SQL
// retains its original text and query plan.
#[derive(Clone, Copy)]
pub(in crate::analyzer::store) enum GoNominationNamespace {
    RawTables,
}

pub(in crate::analyzer::store) static GO_OWNER_METHOD_NAMES_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| go_owner_method_names_sql(GoNominationNamespace::RawTables));

pub(in crate::analyzer::store) fn go_owner_method_names_sql(
    namespace: GoNominationNamespace,
) -> String {
    let (root, callables, types, result) = match namespace {
        GoNominationNamespace::RawTables => (
            format!(
                r#"WITH RECURSIVE root AS (
          SELECT declaration.blob_id,declaration.type_id,declaration.name,file.package_id
          FROM temp.selected_resolution_mounts mount
          JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
          JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id
            AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
          JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id
            AND bridge.source_site=semantic.source_site
          JOIN main.source_go_type_declarations declaration ON declaration.blob_id=bridge.blob_id
            AND declaration.declaration_id=bridge.declaration_id
          JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
            (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
             WHERE placement.mount_ordinal=mount.mount_ordinal))
            AND file.context_id=?3 AND file.source_role IN ('go',?4)
          WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
        ), peers AS (
          SELECT mount.mount_ordinal,mount.blob_id
          FROM temp.selected_resolution_mounts mount
          JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
          JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
            (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
             WHERE placement.mount_ordinal=mount.mount_ordinal))
            AND file.context_id=?3 AND file.source_role IN ('go',?4)
          JOIN root ON root.package_id=file.package_id
          WHERE mount.storage_language='go'
        )"#,
                super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
                super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
            ),
            "main.source_go_callables",
            "main.source_go_types",
            r#"
        SELECT callable.name FROM peers peer
        JOIN main.source_go_callables callable ON callable.blob_id=peer.blob_id
        JOIN root ON 1=1
        WHERE callable.is_method=1 AND (
          (callable.blob_id=root.blob_id AND callable.owner_type_id=root.type_id)
          OR (peer.mount_ordinal,callable.blob_id,callable.declaration_id) IN (
            SELECT receiver.mount_ordinal,receiver.blob_id,receiver.declaration_id
            FROM receivers receiver
            JOIN main.source_go_type_names receiver_name ON receiver_name.blob_id=receiver.blob_id
              AND receiver_name.type_id=receiver.type_id
            JOIN root ON receiver_name.name=root.name))
        ORDER BY callable.name"#
                .to_owned(),
        ),
    };
    format!(
        r#"{root}, receivers(mount_ordinal,blob_id,declaration_id,type_id) AS MATERIALIZED (
          SELECT peer.mount_ordinal,peer.blob_id,callable.declaration_id,callable.receiver_type_id
          FROM peers peer JOIN {callables} callable ON callable.blob_id=peer.blob_id
          WHERE callable.is_method=1 AND callable.receiver_type_id IS NOT NULL
          UNION
          SELECT receiver.mount_ordinal,receiver.blob_id,receiver.declaration_id,type.child1
          FROM receivers receiver JOIN {types} type ON type.blob_id=receiver.blob_id
            AND type.type_id=receiver.type_id WHERE type.child1 IS NOT NULL
        ){result}"#
    )
}

static GO_SELECTED_INTERFACES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"SELECT mount.mount_ordinal,semantic.semantic_key,type.has_named_children,
          EXISTS(SELECT 1 FROM main.source_go_callables callable
            WHERE callable.blob_id=type.blob_id AND callable.owner_type_id=type.type_id
              AND callable.is_method=1)
        FROM temp.selected_resolution_mounts mount
        JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
        JOIN main.source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id
        LEFT JOIN main.source_go_types type ON type.blob_id=declaration.blob_id
          AND type.type_id=declaration.type_id
        JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=declaration.blob_id
          AND bridge.declaration_id=declaration.declaration_id
        JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id
          AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition'
        JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
          (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
           WHERE placement.mount_ordinal=mount.mount_ordinal))
          AND file.context_id=?1 AND file.source_role IN ('go',?2)
        WHERE mount.storage_language='go' AND (type.kind=13 OR type.type_id IS NULL)
        ORDER BY mount.mount_ordinal,semantic.semantic_key"#,
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
    )
});

// Selected named aliases need terminal binding proof. Inline interface aliases
// have no declaration row in GO_SELECTED_INTERFACES_SQL and remain open until
// their inventories can be enumerated through the selected alias projection.
static GO_SELECTED_ALIASES_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"SELECT alias.blob_id,alias.target_type_id,mount.mount_ordinal
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN main.source_go_aliases alias ON alias.blob_id=mount.blob_id
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
              AND file.context_id=?1 AND file.source_role IN ('go',?2)
            WHERE mount.storage_language='go'"#,
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
    )
});

static GO_ALIAS_INTERFACE_HEAD_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"{} SELECT
          EXISTS(SELECT 1 FROM head JOIN main.source_go_types ty
            ON ty.blob_id=head.blob_id AND ty.type_id=head.type_id
            WHERE ty.kind=13 AND head.pointer_hops=0),
          EXISTS(SELECT 1 FROM head JOIN main.source_go_types ty
            ON ty.blob_id=head.blob_id AND ty.type_id=head.type_id
            WHERE ty.kind=0 AND head.pointer_hops=0),
          EXISTS(SELECT 1 FROM head JOIN main.source_go_types ty
            ON ty.blob_id=head.blob_id AND ty.type_id=head.type_id
            WHERE head.depth>={GO_SOURCE_TYPE_HEAD_DEPTH} AND ty.kind IN (1,7,8)),
          EXISTS(SELECT 1 FROM head
            LEFT JOIN main.source_go_types ty
              ON ty.blob_id=head.blob_id AND ty.type_id=head.type_id
            WHERE ty.type_id IS NULL OR ty.kind NOT BETWEEN 0 AND 14
              OR ty.kind IN (9,10,11,14)
              OR (ty.kind IN (1,7) AND ty.child1 IS NULL)
              OR (ty.kind=8 AND (
                NOT EXISTS (SELECT 1 FROM main.source_go_type_children child
                  WHERE child.blob_id=ty.blob_id AND child.type_id=ty.type_id
                    AND child.ordinal=0)
                OR EXISTS (SELECT 1 FROM main.source_go_type_children sibling
                  WHERE sibling.blob_id=ty.blob_id AND sibling.type_id=ty.type_id
                    AND sibling.ordinal>0))))"#,
        go_source_type_head_sql("SELECT ?1 AS blob_id,?2 AS type_id,0 AS depth", &[])
    )
});

/// Expected context placements lead this read; a missing mount must remain a
/// row. The mount's content identity, not its predecessor placement, is what
/// the Go source admission subsequently checks.
static GO_FORWARD_CENSUS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    format!(
        r#"SELECT package.package_id, package.complete, file.file_version_id,
                 mount.mount_ordinal, mount.blob_id, mount.blob_oid, mount.generation,
                 scope.mount_ordinal
          FROM main.go_package_instances package
          LEFT JOIN ({}) file ON file.package_id=package.package_id
            AND file.context_id=?1 AND file.source_role IN ('go',?2)
          LEFT JOIN temp.selected_resolution_mounts mount
            ON mount.storage_language='go' AND file.file_version_id=coalesce(
              mount.file_version_id,
              (SELECT placed.file_version_id FROM temp.selected_go_transient_placements placed
               WHERE placed.mount_ordinal=mount.mount_ordinal))
          LEFT JOIN temp.selected_resolution_scope_mounts scope
            ON scope.mount_ordinal=mount.mount_ordinal
          WHERE package.context_id=?1 AND package.provider_kind='workspace'
            AND (?3 IS NULL OR package.package_id=?3)
          ORDER BY package.package_id,file.file_version_id,mount.mount_ordinal"#,
        super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
    )
});

pub use brokk_bifrost_resolution::operation::go::GoDirectSupertypeAnswer;

pub use brokk_bifrost_resolution::operation::go::GoForwardEmptyInterfaceScan;

pub type GoDirectSubtypeAnswer =
    brokk_bifrost_resolution::operation::go::GoDirectSubtypeAnswer<GoHierarchyReadKeys>;

#[cfg(any(test, feature = "test-support"))]
pub(super) struct GoEmbeddingSubtypeDiscovery {
    pub(super) candidates: Vec<SemanticId>,
    pub(super) kinds:
        std::collections::HashMap<SemanticId, crate::analyzer::resolution::GoMemberDeclarationKind>,
    pub(super) answer: GoDirectSubtypeAnswer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GoHierarchyCoverageReadKey {
    pub context_id: i64,
    pub selection_fingerprint: [u8; 32],
}

#[derive(Debug, Default)]
pub struct GoHierarchyReadKeys {
    pub coverage: Option<GoHierarchyCoverageReadKey>,
    pub names: Vec<crate::analyzer::store::resolution_typed::GoLookupReadKey>,
}

pub type GoMethodFamilyDirection =
    brokk_bifrost_resolution::operation::go::GoMethodFamilyDirection<GoHierarchyReadKeys>;

pub type GoNativeMethodFamilyAnswer =
    brokk_bifrost_resolution::operation::go::GoNativeMethodFamilyAnswer<GoHierarchyReadKeys>;

struct GoMethodContract {
    lookup: SemanticId,
    interface: SemanticId,
}

pub use brokk_bifrost_resolution::operation::go::GoTypeSupport;

#[derive(Clone)]
enum GoAliasDeclStep {
    Reference {
        reference: SemanticId,
        pointer: bool,
        generic: bool,
    },
    StructuralNonMatch,
}

#[derive(Clone)]
enum GoAliasTerminal {
    Selected(SemanticId, bool, bool),
    Universe(crate::analyzer::resolution::UniverseEntry),
    StructuralNonMatch,
}

#[derive(Default)]
struct GoSpellingUnderlyingCopies {
    read_keys: Vec<crate::analyzer::store::resolution_typed::GoLookupReadKey>,
    by_target: std::collections::HashMap<SemanticId, Vec<(SemanticId, bool)>>,
    open_owners: Vec<(SemanticId, &'static str)>,
    open_reasons: Vec<&'static str>,
}

#[derive(Default)]
struct GoTargetAliasNames {
    names: Vec<String>,
    overflowed: bool,
}

#[derive(Default)]
struct GoSpellingAliasTargets {
    read_keys: Vec<crate::analyzer::store::resolution_typed::GoLookupReadKey>,
    by_target: std::collections::HashMap<SemanticId, GoTargetAliasNames>,
    open_reasons: Vec<&'static str>,
}

#[derive(Default)]
struct GoAnswerSpellingDeliveries {
    underlying_common: std::collections::HashSet<String>,
    alias_common: std::collections::HashSet<String>,
}

#[derive(Default)]
struct GoMountAliasHeads {
    by_spelling: std::collections::HashMap<String, Vec<(i64, String, i64)>>,
    deep_spellings: std::collections::HashSet<String>,
    unknown_open_reason: Option<&'static str>,
}

enum GoInverseAliasHead {
    Named(String),
    DeepNamed(String),
    NonNamed,
    Open(&'static str),
}

impl SelectedResolutionOperation<'_, '_> {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn go_point_post_read_cancel_probe(&self) {
        GO_POINT_POST_READ_CANCEL.with(|cell| {
            let mut state = cell.get();
            if state.remaining > 0 {
                state.remaining -= 1;
                if state.remaining == 0 {
                    state.fired = true;
                    cell.set(state);
                    self.ready.inventory.selected_read_cancellation().cancel();
                } else {
                    cell.set(state);
                }
            }
        });
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn go_point_uniqueness_step_probe(&self) {
        GO_POINT_POST_READ_CANCEL.with(|cell| {
            let mut state = cell.get();
            if state.fired {
                state.uniqueness_steps_after_stop += 1;
                cell.set(state);
            }
        });
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_hierarchy_method_identity(
        &self,
        context_id: i64,
        source_role: &str,
        method: SemanticId,
    ) -> Result<Option<(String, i64)>> {
        let (Some(mount), Some(key)) = (method.ordinal(), method.local_key()) else {
            return Ok(None);
        };
        self.ready
            .inventory
            .connection()
            .prepare_cached(GO_HIERARCHY_METHOD_IDENTITY_SQL.as_str())?
            .query_row(params![mount, key, context_id, source_role], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()
            .map_err(Into::into)
    }

    /// Return selected method identities for both directions. Each direction
    /// closes independently; an incomplete inverse never certifies absence.
    pub fn go_native_method_family(
        &self,
        context_id: i64,
        source_role: &str,
        method: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoNativeMethodFamilyAnswer> {
        self.visit_go_native_method_family(
            context_id,
            source_role,
            method,
            cancellation,
            session,
            |_, _| Ok(()),
        )
    }

    /// Visit each finalized inverse selection while its proof is still current,
    /// before a later proof can consume the remaining allowance.
    #[allow(clippy::too_many_arguments)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn visit_go_native_method_family(
        &self,
        context_id: i64,
        source_role: &str,
        method: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        mut publish_inverse: impl FnMut(&Self, &[SemanticId]) -> Result<()>,
    ) -> Result<GoNativeMethodFamilyAnswer> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        let cancellation = &effective;
        let mut answer = GoNativeMethodFamilyAnswer::default();
        let walk = GoHierarchyWalk::new(cancellation, session);
        let outcome = (|| -> GoHierarchyWalkResult<()> {
            walk.check()?;
            if let Some(reason) = go_hierarchy_excluded_caller(source_role) {
                answer.implements.open_reasons.push(reason);
                answer.implemented_by.open_reasons.push(reason);
                return Ok(());
            }
            let coverage_key = GoHierarchyCoverageReadKey {
                context_id,
                selection_fingerprint: self.ready.inventory.fingerprint(),
            };
            answer.implements.read_keys.coverage = Some(coverage_key);
            answer.implemented_by.read_keys.coverage = Some(coverage_key);
            if let Some(reason) = self
                .go_walk_selection_coverage(context_id, source_role, &walk)?
                .incomplete_reason()
            {
                answer.implements.open_reasons.push(reason);
                answer.implemented_by.open_reasons.push(reason);
            }
            walk.step()?;
            let Some((name, _)) =
                self.go_hierarchy_method_identity(context_id, source_role, method)?
            else {
                answer
                    .implements
                    .open_reasons
                    .push("method has no selected Go declaration identity");
                answer
                    .implemented_by
                    .open_reasons
                    .push("method has no selected Go declaration identity");
                return Ok(());
            };
            let lookup = self.go_static_member_lookup(&name);
            let typed = self.ready.typed_source();
            let Some(keys) = typed.go_lookup_read_keys(
                &[lookup],
                TypedFactRelation::InterfaceMethodLookup,
                cancellation,
            )?
            else {
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            };
            answer
                .implements
                .read_keys
                .names
                .extend(keys.iter().copied());
            answer.implemented_by.read_keys.names.extend(keys);
            let mut nominations = Vec::new();
            let mut stopped = false;
            let mut callback =
                |page: &[crate::analyzer::store::resolution_typed::GoLookupCandidate]| {
                    if walk.step().is_err() {
                        stopped = true;
                        return Ok(false);
                    }
                    nominations.extend_from_slice(page);
                    Ok(true)
                };
            let outcome = typed.visit_go_interface_method_candidate_pages(
                &[lookup],
                cancellation,
                &mut TypedFactPageVisitor::new(&mut callback),
            )?;
            walk.finish_visit(stopped, &outcome)?;
            let connection = self.ready.inventory.connection();
            let mut interfaces = Vec::new();
            for nomination in nominations {
                walk.step()?;
                let role = match self.go_source_role_for_mount_read(
                    context_id,
                    nomination.mount,
                    cancellation,
                ) {
                    Ok(role) => role,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => {
                        return Err(GoHierarchyExit::Store(error));
                    }
                };
                let Some(role) = role else {
                    answer
                        .implements
                        .open_reasons
                        .push("interface candidate source role is unavailable");
                    continue;
                };
                if role != "go" && role != source_role {
                    continue;
                }
                let mut statement =
                    connection.prepare_cached(GO_METHOD_INTERFACE_OWNERS_SQL.as_str())?;
                let owners = statement
                    .query_map(
                        params![
                            nomination.mount.get(),
                            nomination.blob_id,
                            &name,
                            context_id,
                            source_role
                        ],
                        |row| row.get::<_, u32>(0),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let excluded = (method.ordinal() == Some(nomination.mount.get()))
                    .then(|| method.local_key())
                    .flatten();
                if go_interface_method_unbound(
                    connection,
                    nomination.blob_id,
                    &name,
                    &owners,
                    excluded,
                )? {
                    answer
                        .implements
                        .open_reasons
                        .push("interface method has no declaring interface identity");
                }
                interfaces.extend(
                    owners
                        .into_iter()
                        .map(|key| SemanticId::local(nomination.mount.get(), key)),
                );
            }
            interfaces.sort_unstable();
            interfaces.dedup();
            for interface in interfaces {
                walk.step()?;
                let Some(outcomes) = self.go_candidate_method_satisfaction(
                    context_id,
                    source_role,
                    method,
                    GoMethodContract { lookup, interface },
                    &walk,
                )?
                else {
                    answer
                        .implements
                        .open_reasons
                        .push("Go forward admission unavailable");
                    continue;
                };
                let mut seeds = Vec::new();
                let mut interface_methods = Vec::new();
                let mut direct_satisfies = false;
                for outcome in outcomes {
                    seeds.extend(
                        outcome
                            .candidate_receivers
                            .iter()
                            .map(|receiver| receiver.identity()),
                    );
                    interface_methods.extend(outcome.methods.iter().copied());
                    match outcome.outcome {
                        GoMethodSatisfaction::Satisfies => {
                            direct_satisfies = true;
                            answer.implements.methods.extend(outcome.methods)
                        }
                        GoMethodSatisfaction::Inconclusive(reason) => {
                            answer.implements.open_reasons.push(reason)
                        }
                        GoMethodSatisfaction::DoesNotSatisfy => {}
                    }
                }
                seeds.sort_unstable();
                seeds.dedup();
                interface_methods.sort_unstable();
                interface_methods.dedup();
                // Either a direct proof already selected the queried method, or no
                // method of this interface matches the lookup.
                if direct_satisfies || interface_methods.is_empty() {
                    continue;
                }
                // A direct owner that does not satisfy the interface on its own can
                // still implement it through a type that embeds it, so the negative
                // is complete only after the embedding closure finds no such proof.
                if seeds.is_empty() {
                    answer
                        .implements
                        .open_reasons
                        .push("method receiver frontier is unavailable");
                } else {
                    let mut promoted = false;
                    let mut closure = GoDirectSubtypeAnswer {
                        edges: Vec::new(),
                        ambiguous: Vec::new(),
                        open: Vec::new(),
                        open_reasons: Vec::new(),
                        read_keys: GoHierarchyReadKeys::default(),
                    };
                    let closed = self.go_close_satisfying_embeddings_walk(
                        context_id,
                        source_role,
                        interface,
                        &[],
                        &seeds,
                        &[0, 1],
                        &walk,
                        &mut closure,
                        |_, result| {
                            promoted |= result.selections.contains(&(lookup, method));
                            Ok(std::ops::ControlFlow::Continue(()))
                        },
                    );
                    answer
                        .implements
                        .read_keys
                        .names
                        .extend(closure.read_keys.names);
                    answer.implements.open_reasons.extend(closure.open_reasons);
                    if promoted {
                        // The promoted proof selects the queried method, but it
                        // does not associate each earlier formal ID with that
                        // selection. Those IDs include negative or inconclusive
                        // outcomes, so none can be published from this proof.
                        answer
                            .implements
                            .open_reasons
                            .push("promoted method selection does not certify earlier formal IDs");
                    }
                    closed?;
                }
            }

            walk.check()?;
            answer.implements.methods.sort_unstable();
            answer.implements.methods.dedup();
            answer
                .implements
                .methods
                .retain(|candidate| *candidate != method);

            let (Some(ordinal), Some(key)) = (method.ordinal(), method.local_key()) else {
                return Ok(());
            };
            let owner: Option<u32> = connection
                .prepare_cached(GO_INTERFACE_OWNER_FOR_METHOD_SQL.as_str())?
                .query_row(params![ordinal, key, context_id, source_role], |row| {
                    row.get(0)
                })
                .optional()?;
            let Some(owner) = owner else {
                walk.step()?;
                let anonymous_interface_method: bool = connection
                    .prepare_cached(GO_ANONYMOUS_INTERFACE_METHOD_SQL)?
                    .query_row(params![ordinal, key], |row| row.get(0))?;
                walk.check()?;
                if anonymous_interface_method {
                    answer
                        .implemented_by
                        .open_reasons
                        .push("interface method has no declaring interface identity");
                }
                return Ok(());
            };
            let interface = SemanticId::local(ordinal, owner);
            // Interface methods describe contracts, not executable implementations.
            // Type satisfaction still uses interface receivers in the hierarchy path.
            answer.implements.methods.clear();
            let mut satisfaction = GoDirectSubtypeAnswer {
                edges: Vec::new(),
                ambiguous: Vec::new(),
                open: Vec::new(),
                open_reasons: Vec::new(),
                read_keys: GoHierarchyReadKeys::default(),
            };
            let discovered = self.go_discovered_receivers_for_lookup_walk(
                context_id,
                source_role,
                lookup,
                &name,
                &walk,
                &mut satisfaction,
            );
            let seeds = match discovered {
                Ok(seeds) => seeds,
                Err(exit) => {
                    answer
                        .implemented_by
                        .read_keys
                        .names
                        .extend(satisfaction.read_keys.names);
                    answer
                        .implemented_by
                        .open_reasons
                        .extend(satisfaction.open_reasons);
                    return Err(exit);
                }
            };
            walk.check()?;
            let mut owners = seeds
                .iter()
                .map(|receiver| receiver.identity())
                .collect::<Vec<_>>();
            owners.sort_unstable();
            owners.dedup();
            let mut emitted = HashSet::default();
            let mut closure = GoDirectSubtypeAnswer {
                edges: Vec::new(),
                ambiguous: Vec::new(),
                open: Vec::new(),
                open_reasons: Vec::new(),
                read_keys: GoHierarchyReadKeys::default(),
            };
            let closed = self.go_close_satisfying_embeddings_walk(
                context_id,
                source_role,
                interface,
                &[],
                &owners,
                &[0, 1],
                &walk,
                &mut closure,
                |kind, result| {
                    if walk.step().is_err() {
                        answer
                            .implemented_by
                            .open_reasons
                            .push("method selection cancelled or exhausted its budget");
                        return Ok(std::ops::ControlFlow::Continue(()));
                    }
                    // Interface receivers certify contracts, not executable methods.
                    match kind {
                        Some(crate::analyzer::resolution::GoMemberDeclarationKind::Interface {
                            ..
                        }) => {
                            return Ok(std::ops::ControlFlow::Continue(()));
                        }
                        Some(_) => {}
                        None => {
                            answer
                                .implemented_by
                                .open_reasons
                                .push("method receiver kind is unavailable");
                            return Ok(std::ops::ControlFlow::Continue(()));
                        }
                    }
                    let mut selected = Vec::new();
                    for &(selected_name, selected_method) in &result.selections {
                        if selected_name == lookup
                            && selected_method != method
                            && emitted.insert(selected_method)
                        {
                            selected.push(selected_method);
                        }
                    }
                    answer
                        .implemented_by
                        .methods
                        .extend(selected.iter().copied());
                    if !selected.is_empty() {
                        publish_inverse(self, &selected)?;
                    }
                    Ok(std::ops::ControlFlow::Continue(()))
                },
            );
            answer
                .implemented_by
                .read_keys
                .names
                .extend(satisfaction.read_keys.names);
            answer
                .implemented_by
                .read_keys
                .names
                .extend(closure.read_keys.names);
            answer
                .implemented_by
                .open_reasons
                .extend(satisfaction.open_reasons);
            answer
                .implemented_by
                .open_reasons
                .extend(closure.open_reasons);
            closed?;
            answer.implemented_by.methods.sort_unstable();
            answer.implemented_by.methods.dedup();
            answer
                .implemented_by
                .methods
                .retain(|candidate| *candidate != method);
            Ok(())
        })();
        answer
            .implements
            .methods
            .retain(|candidate| *candidate != method);
        answer.implements.methods.sort_unstable();
        answer.implements.methods.dedup();
        answer
            .implemented_by
            .methods
            .retain(|candidate| *candidate != method);
        answer.implemented_by.methods.sort_unstable();
        answer.implemented_by.methods.dedup();
        match outcome.and_then(|()| walk.check()) {
            Ok(()) => {}
            Err(GoHierarchyExit::Store(error)) => return Err(error),
            Err(GoHierarchyExit::Stopped(cause)) => {
                let reason = match cause {
                    GoHierarchyStopCause::Cancelled => "hierarchy request cancelled",
                    GoHierarchyStopCause::BudgetExceeded => "hierarchy budget exceeded",
                    GoHierarchyStopCause::SessionUnavailable => "hierarchy session unavailable",
                };
                for direction in [&mut answer.implements, &mut answer.implemented_by] {
                    direction
                        .open_reasons
                        .push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                    direction.open_reasons.push(reason);
                    direction
                        .open_reasons
                        .push("method family cancelled or exhausted its budget");
                }
            }
        }
        Ok(answer)
    }
}

/// Whether a nomination's file can supply facts to the current read.
enum GoCandidateFile {
    /// The file's own source role.
    Readable(String),
    /// The file is provably outside the read, so nothing is missing.
    Skipped,
    /// The file may belong to the read but its facts cannot be used.
    Unavailable,
}

/// The subset of `receiver_forms` that decides satisfaction for an embedding
/// candidate. The method set of `*S` contains that of a struct `S`, and a
/// pointer to an interface has no methods.
pub(super) fn go_candidate_receiver_forms(
    kind: Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
    receiver_forms: &[u32],
) -> Vec<u32> {
    match kind {
        Some(crate::analyzer::resolution::GoMemberDeclarationKind::Struct { .. }) => {
            receiver_forms.iter().copied().max().into_iter().collect()
        }
        Some(crate::analyzer::resolution::GoMemberDeclarationKind::Interface { .. }) => {
            receiver_forms
                .iter()
                .copied()
                .filter(|&form| form == 0)
                .collect()
        }
        _ => receiver_forms.to_vec(),
    }
}

impl SelectedResolutionOperation<'_, '_> {
    /// Classify one file in the active build world, or `None` when no world
    /// is active and the caller's visible role decides instead.
    fn go_active_world_file(
        &self,
        context_id: i64,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<GoCandidateFile>, super::go_world::GoReadError> {
        use brokk_bifrost_resolution::resolution::go_external_authority::GoDeclaringPackage;
        let active = self
            .ready
            .go_definition_contexts
            .borrow()
            .active_world
            .clone();
        let Some(world) = active else {
            return Ok(None);
        };
        if world.context_id != context_id {
            return Ok(Some(GoCandidateFile::Unavailable));
        }
        Ok(Some(
            match self
                .ready
                .go_world_mount(&world, mount.get(), cancellation)?
            {
                // The native facts of a cgo file are not the compiled ones.
                (GoDeclaringPackage::Selected(_), Some(placement))
                    if matches!(placement.source_role.as_str(), "go" | "test" | "xtest") =>
                {
                    GoCandidateFile::Readable(placement.source_role)
                }
                (GoDeclaringPackage::Excluded, _) => GoCandidateFile::Skipped,
                _ => GoCandidateFile::Unavailable,
            },
        ))
    }

    fn go_candidate_file(
        &self,
        context_id: i64,
        visible_role: &str,
        mount: SelectedResolutionMountOrdinal,
        cancellation: &CancellationToken,
    ) -> std::result::Result<GoCandidateFile, super::go_world::GoReadError> {
        if let Some(file) = self.go_active_world_file(context_id, mount, cancellation)? {
            return Ok(file);
        }
        Ok(
            match self.go_source_role_for_mount_read(context_id, mount, cancellation)? {
                None => GoCandidateFile::Unavailable,
                Some(role) if role == "go" || role == visible_role => {
                    GoCandidateFile::Readable(role)
                }
                Some(_) => GoCandidateFile::Skipped,
            },
        )
    }

    /// The role a per-file statement binds for `mount`: the file's own role in
    /// an active build world, and otherwise the caller's visible role.
    fn go_file_statement_role<'role>(
        &self,
        context_id: i64,
        visible_role: &'role str,
        mount: u32,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Option<std::borrow::Cow<'role, str>>, super::go_world::GoReadError>
    {
        let mount = SelectedResolutionMountOrdinal::new(mount);
        Ok(
            match self.go_active_world_file(context_id, mount, cancellation)? {
                None => Some(std::borrow::Cow::Borrowed(visible_role)),
                Some(GoCandidateFile::Readable(role)) => Some(std::borrow::Cow::Owned(role)),
                Some(GoCandidateFile::Skipped | GoCandidateFile::Unavailable) => None,
            },
        )
    }

    fn go_hierarchy_file_role(
        &self,
        context_id: i64,
        visible_role: &str,
        ordinal: SelectedResolutionMountOrdinal,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<Option<String>> {
        #[cfg(any(test, feature = "test-support"))]
        embedding_discovery_probe::forward_role_read();
        let file =
            match self.go_candidate_file(context_id, visible_role, ordinal, walk.cancellation) {
                Ok(file) => file,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                }
                Err(super::go_world::GoReadError::Store(error)) => {
                    return Err(GoHierarchyExit::Store(error));
                }
            };
        Ok(match file {
            GoCandidateFile::Readable(role) => Some(role),
            GoCandidateFile::Skipped | GoCandidateFile::Unavailable => None,
        })
    }

    fn with_go_hierarchy_forward<T>(
        &self,
        context_id: i64,
        source_role: &str,
        owner: SemanticId,
        walk: &GoHierarchyWalk<'_>,
        run: impl FnOnce(&mut crate::analyzer::resolution::FactResolutionOperation<'_>) -> Result<T>,
    ) -> GoHierarchyWalkResult<Option<T>> {
        walk.check()?;
        let Some(ordinal) = owner.ordinal() else {
            return Ok(None);
        };
        let mount = self
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        let path = mount.persisted_relative_path();
        match self.with_go_hierarchy_forward_at_path(
            context_id,
            source_role,
            SelectedResolutionMountOrdinal::new(ordinal),
            path,
            walk,
            |forward| run(forward).map_err(GoHierarchyExit::from),
        )? {
            Ok(value) => Ok(Some(value)),
            Err(GoHierarchyForwardUnavailable::ImportContext)
            | Err(GoHierarchyForwardUnavailable::ForwardAdmission) => Ok(None),
        }
    }

    fn with_go_hierarchy_forward_at_path<T>(
        &self,
        context_id: i64,
        source_role: &str,
        owner_mount: SelectedResolutionMountOrdinal,
        path: &str,
        walk: &GoHierarchyWalk<'_>,
        run: impl FnOnce(
            &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        ) -> GoHierarchyWalkResult<T>,
    ) -> GoHierarchyWalkResult<std::result::Result<T, GoHierarchyForwardUnavailable>> {
        let cancellation = walk.cancellation;
        let session = walk.session;
        walk.check()?;
        let Some(actual_role) =
            self.go_hierarchy_file_role(context_id, source_role, owner_mount, walk)?
        else {
            walk.check()?;
            return Ok(Err(GoHierarchyForwardUnavailable::ImportContext));
        };
        let prepared = match self.go_file_import_context_with_role(
            context_id,
            path,
            &actual_role,
            cancellation,
        )? {
            GoPreparedImportContextOutcome::Ready(prepared) => *prepared,
            GoPreparedImportContextOutcome::Cancelled => {
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            }
            GoPreparedImportContextOutcome::Unavailable => {
                walk.check()?;
                return Ok(Err(GoHierarchyForwardUnavailable::ImportContext));
            }
        };
        let context = match self.prepare_context(
            prepared.context,
            cancellation,
            &SelectedResolutionContextMetrics,
        )? {
            SelectedResolutionContextValidationOutcome::Ready(context) => context,
            SelectedResolutionContextValidationOutcome::Cancelled => {
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            }
        };
        #[cfg(any(test, feature = "test-support"))]
        hierarchy_preparation_stop_probe::fire(session);
        walk.check()?;
        let Some(blueprint) = self.ready.publish_prepared_context(
            context,
            cancellation,
            session,
            Some(&self.jvm_context_blueprints),
            |blueprint| {
                if go_token_stopped(cancellation) || !session.observe_cancellation() {
                    return Ok(ContextRegistrationOutcome::Cancelled);
                }
                self.ready.register_context(blueprint, cancellation)
            },
        )?
        else {
            return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
        };
        walk.check()?;
        let lexical = self.ready.lexical_source();
        let typed = self.ready.typed_source();
        let lexical = SeamProfiled::observing(&lexical);
        let typed = SeamProfiled::observing(&typed);
        let value = self.with_go_forward_operation(
            GoForwardOperationContext {
                blueprint: &blueprint,
                demand: prepared.demand,
                caller_path: path,
                lexical: &lexical,
                typed: &typed,
                cancellation,
                session,
            },
            None,
            |forward| match run(forward) {
                Ok(value) => Ok(Ok(value)),
                Err(GoHierarchyExit::Stopped(cause)) => Ok(Err(cause)),
                Err(GoHierarchyExit::Store(error)) => Err(error),
            },
        )?;
        match value {
            std::ops::ControlFlow::Continue(Ok(value)) => {
                walk.check()?;
                Ok(Ok(value))
            }
            std::ops::ControlFlow::Continue(Err(cause)) => Err(GoHierarchyExit::Stopped(cause)),
            std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Cancelled(_)) => {
                Err(GoHierarchyExit::Stopped(walk.stop_cause()))
            }
            std::ops::ControlFlow::Break(super::go_demand::GoForwardStop::Unavailable) => {
                walk.check()?;
                Ok(Err(GoHierarchyForwardUnavailable::ForwardAdmission))
            }
        }
    }

    fn go_interface_method_inventory(
        &self,
        context_id: i64,
        source_role: &str,
        owner: SemanticId,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<
        Option<
            crate::analyzer::resolution::fact_resolution::go_methods::GoInterfaceMethodInventory,
        >,
    > {
        #[cfg(any(test, feature = "test-support"))]
        if inventory_stop_probe::fire(walk.session) {
            return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
        }
        self.with_go_hierarchy_forward(context_id, source_role, owner, walk, |forward| {
            forward.go_interface_method_inventory(owner)
        })
        .map(Option::flatten)
    }

    fn go_candidate_method_satisfaction(
        &self,
        context_id: i64,
        visible_role: &str,
        method: SemanticId,
        contract: GoMethodContract,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<Option<Vec<crate::analyzer::resolution::GoInterfaceSatisfaction>>>
    {
        let cancellation = walk.cancellation;
        let Some(ordinal) = method.ordinal() else {
            return Ok(None);
        };
        let GoMethodContract { lookup, interface } = contract;
        let source_role = match self.go_source_role_for_mount_read(
            context_id,
            SelectedResolutionMountOrdinal::new(ordinal),
            cancellation,
        ) {
            Ok(Some(role)) => role,
            Ok(None) => return Ok(None),
            Err(super::go_world::GoReadError::Cancelled) => {
                return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
            }
            Err(super::go_world::GoReadError::Store(error)) => {
                return Err(GoHierarchyExit::Store(error));
            }
        };
        self.with_go_hierarchy_forward(context_id, &source_role, method, walk, |forward| {
            forward.go_method_satisfaction(method, lookup, &[interface], |candidate| {
                self.go_hierarchy_method_identity(context_id, visible_role, candidate)
            })
        })
    }

    fn go_selected_type_satisfaction(
        &self,
        context_id: i64,
        source_role: &str,
        receiver: crate::analyzer::resolution::ResolutionTypeRef,
        interface: SemanticId,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<
        Option<crate::analyzer::resolution::fact_resolution::go_methods::GoTypeSatisfaction>,
    > {
        self.with_go_hierarchy_forward(
            context_id,
            source_role,
            receiver.identity(),
            walk,
            |forward| {
                forward.go_type_satisfaction(receiver, interface, |candidate| {
                    self.go_hierarchy_method_identity(context_id, source_role, candidate)
                })
            },
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn go_selected_type_satisfaction_for_test(
        &self,
        context_id: i64,
        source_role: &str,
        receiver: crate::analyzer::resolution::ResolutionTypeRef,
        interface: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<
        Option<crate::analyzer::resolution::fact_resolution::go_methods::GoMethodSatisfaction>,
    > {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        let cancellation = &effective;
        let walk = GoHierarchyWalk::new(cancellation, session);
        match self.go_selected_type_satisfaction(
            context_id,
            source_role,
            receiver,
            interface,
            &walk,
        ) {
            Ok(value) => Ok(value.map(|result| result.outcome)),
            Err(GoHierarchyExit::Stopped(_)) => Ok(None),
            Err(GoHierarchyExit::Store(error)) => Err(error),
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_receiver_lookup_nominations(
        &self,
        context_id: i64,
        source_role: &str,
        lookup: SemanticId,
        name: &str,
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
    ) -> GoHierarchyWalkResult<(
        Vec<crate::analyzer::resolution::ResolutionTypeRef>,
        Vec<SemanticId>,
    )> {
        let cancellation = walk.cancellation;
        walk.check()?;
        let mut candidate_owners = Vec::new();
        let typed = self.ready.typed_source();
        match typed.go_lookup_read_keys(
            &[lookup],
            TypedFactRelation::InterfaceMethodLookup,
            cancellation,
        )? {
            Some(keys) => answer.read_keys.names.extend(keys),
            None => {
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            }
        }
        let mut interface_nominations = Vec::new();
        let mut interface_stopped = false;
        let mut interface_callback =
            |page: &[crate::analyzer::store::resolution_typed::GoLookupCandidate]| {
                if walk.step().is_err() {
                    interface_stopped = true;
                    return Ok(false);
                }
                interface_nominations.extend_from_slice(page);
                Ok(true)
            };
        let interface_outcome = typed.visit_go_interface_method_candidate_pages(
            &[lookup],
            cancellation,
            &mut TypedFactPageVisitor::new(&mut interface_callback),
        )?;
        walk.finish_visit(interface_stopped, &interface_outcome)?;
        let connection = self.ready.inventory.connection();
        for nomination in interface_nominations {
            walk.step()?;
            let Some(role) = (match self.go_source_role_for_mount_read(
                context_id,
                nomination.mount,
                cancellation,
            ) {
                Ok(role) => role,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                }
                Err(super::go_world::GoReadError::Store(error)) => {
                    return Err(GoHierarchyExit::Store(error));
                }
            }) else {
                answer
                    .open_reasons
                    .push("interface candidate source role is unavailable");
                continue;
            };
            if role != "go" && role != source_role {
                continue;
            }
            let mut statement =
                connection.prepare_cached(GO_METHOD_INTERFACE_OWNERS_SQL.as_str())?;
            let owners = statement
                .query_map(
                    params![
                        nomination.mount.get(),
                        nomination.blob_id,
                        name,
                        context_id,
                        source_role
                    ],
                    |row| row.get::<_, u32>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let unbound =
                go_interface_method_unbound(connection, nomination.blob_id, name, &owners, None)?;
            candidate_owners.extend(owners.into_iter().map(|key| {
                crate::analyzer::resolution::ResolutionTypeRef::new(
                    SemanticId::local(nomination.mount.get(), key),
                    0,
                )
            }));
            if unbound {
                answer
                    .open_reasons
                    .push("interface method has no declaring interface identity");
            }
        }
        walk.check()?;
        let lookups = [DeferredMemberOwnerLookupName::new(lookup)];
        let mut methods = Vec::new();
        let mut stopped = false;
        let mut callback = |page: &[SelectedTypedRow<LoweredDeferredMemberOwner>]| {
            if walk.step().is_err() {
                stopped = true;
                return Ok(false);
            }
            methods.extend(page.iter().filter_map(|row| {
                (row.row().kind() == ResolutionMemberKind::Method).then_some(row.row().definition())
            }));
            Ok(true)
        };
        let outcome = typed.visit_deferred_member_owner_pages_for_lookup_names(
            TypedFactRequest::new(&lookups),
            cancellation,
            &mut TypedFactPageVisitor::new(&mut callback),
        )?;
        walk.finish_visit(stopped, &outcome)?;
        methods.sort_unstable();
        methods.dedup();
        Ok((candidate_owners, methods))
    }

    fn go_discovered_receivers_for_lookup_walk(
        &self,
        context_id: i64,
        source_role: &str,
        lookup: SemanticId,
        name: &str,
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
    ) -> GoHierarchyWalkResult<Vec<crate::analyzer::resolution::ResolutionTypeRef>> {
        let cancellation = walk.cancellation;
        let (mut candidates, methods) = self.go_receiver_lookup_nominations(
            context_id,
            source_role,
            lookup,
            name,
            walk,
            answer,
        )?;
        for method in methods {
            walk.step()?;
            let ordinal = method.ordinal().expect("selected method has a mount");
            let Some(role) = (match self.go_source_role_for_mount_read(
                context_id,
                SelectedResolutionMountOrdinal::new(ordinal),
                cancellation,
            ) {
                Ok(role) => role,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                }
                Err(super::go_world::GoReadError::Store(error)) => {
                    return Err(GoHierarchyExit::Store(error));
                }
            }) else {
                answer
                    .open_reasons
                    .push("method candidate source role is unavailable");
                continue;
            };
            if role != "go" && role != source_role {
                continue;
            }
            let Some(result) =
                self.with_go_hierarchy_forward(context_id, &role, method, walk, |forward| {
                    forward.go_method_receiver_candidates(method)
                })?
            else {
                answer.open_reasons.push("Go forward admission unavailable");
                continue;
            };
            if !result.complete {
                answer
                    .open_reasons
                    .push("method receiver frontier is incomplete or ambiguous");
            }
            candidates.extend(result.receivers);
        }
        candidates.sort_unstable();
        candidates.dedup();
        walk.check()?;
        Ok(candidates)
    }

    #[allow(clippy::too_many_arguments)]
    fn go_close_satisfying_embeddings_walk(
        &self,
        context_id: i64,
        source_role: &str,
        interface: SemanticId,
        skip_satisfaction_for: &[SemanticId],
        seeds: &[SemanticId],
        receiver_forms: &[u32],
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        mut finalized: impl FnMut(
            Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
            &crate::analyzer::resolution::fact_resolution::go_methods::GoTypeSatisfaction,
        ) -> Result<std::ops::ControlFlow<()>>,
    ) -> GoHierarchyWalkResult<()> {
        // The largest-form rule below holds for a value receiver and one pointer
        // level only; deeper indirections are not legal receiver forms.
        assert!(
            !receiver_forms.is_empty() && receiver_forms.iter().all(|&form| form <= 1),
            "Go receiver forms are a nonempty subset of {{0, 1}}: {receiver_forms:?}"
        );
        self.go_record_hierarchy_selection_coverage(context_id, source_role, answer, walk)?;
        let mut confirmed_edges: Option<std::collections::HashSet<SemanticId>> = None;
        let outcome = self.go_walk_embedding_candidates(
            context_id,
            source_role,
            seeds,
            walk,
            answer,
            &mut GoAnswerSpellingDeliveries::default(),
            |parent, kind, answer| {
                if !skip_satisfaction_for.contains(&parent) {
                    self.go_check_embedded_candidate_satisfaction(
                        context_id,
                        source_role,
                        interface,
                        parent,
                        kind,
                        receiver_forms,
                        walk,
                        answer,
                        &mut finalized,
                    )?;
                }
                Ok(())
            },
            |parent, answer| {
                let confirmed =
                    confirmed_edges.get_or_insert_with(|| answer.edges.iter().copied().collect());
                if !confirmed.contains(&parent) && !skip_satisfaction_for.contains(&parent) {
                    answer.open.push(parent);
                }
            },
        );
        answer.open.append(&mut answer.ambiguous);
        answer.edges.sort_unstable();
        answer.edges.dedup();
        answer.open.sort_unstable();
        answer.open.dedup();
        outcome?;
        walk.check()?;
        Ok(())
    }

    /// Prove each receiver form of one candidate. `finalized` sees every
    /// satisfying form and returns `Break` when that form settles the candidate.
    /// Its other forms are then neither proven nor reported as open.
    #[allow(clippy::too_many_arguments)]
    fn go_check_embedded_candidate_satisfaction(
        &self,
        context_id: i64,
        source_role: &str,
        interface: SemanticId,
        parent: SemanticId,
        kind: Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
        receiver_forms: &[u32],
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        mut finalized: impl FnMut(
            Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
            &crate::analyzer::resolution::fact_resolution::go_methods::GoTypeSatisfaction,
        ) -> Result<std::ops::ControlFlow<()>>,
    ) -> GoHierarchyWalkResult<()> {
        let mut satisfied = false;
        let mut unsettled = Vec::new();
        for form in go_candidate_receiver_forms(kind, receiver_forms) {
            if walk.check().is_err() {
                unsettled.push("embedding proof was cancelled or exhausted its budget");
                break;
            }
            if form != 0 && kind.is_none() {
                unsettled.push("embedded candidate declaration kind is unavailable");
                continue;
            }
            let receiver = crate::analyzer::resolution::ResolutionTypeRef::new(parent, form);
            match self.go_selected_type_satisfaction(
                context_id,
                source_role,
                receiver,
                interface,
                walk,
            )? {
                Some(result) if result.outcome == GoMethodSatisfaction::Satisfies => {
                    if !satisfied {
                        satisfied = true;
                        answer.edges.push(parent);
                    }
                    let flow = finalized(kind, &result)?;
                    #[cfg(any(test, feature = "test-support"))]
                    strict_positive_stop_probe::fire(kind, &result, walk.session);
                    if flow.is_break() {
                        return Ok(());
                    }
                }
                Some(result) => {
                    if let GoMethodSatisfaction::Inconclusive(reason) = result.outcome {
                        unsettled.push(reason);
                    }
                }
                None => unsettled.push("embedded candidate satisfaction context is unavailable"),
            }
        }
        if !unsettled.is_empty() {
            answer.open.push(parent);
            answer.open_reasons.extend(unsettled);
        }
        Ok(())
    }

    fn go_literal_owner_candidates(
        &self,
        mount: u32,
        self_declaration_id: i64,
        start_type_id: i64,
        walk: &GoHierarchyWalk<'_>,
        queue: &mut std::collections::VecDeque<SemanticId>,
        answer: &mut GoDirectSubtypeAnswer,
    ) -> GoHierarchyWalkResult<()> {
        use crate::analyzer::store::selected_read::queries::go::{
            GoDeclarationOwnersKey, GoHasAliasOwnerForTypeId, GoParenthesizedParentTypes,
            GoTypeDeclarationOwnersForTypeId, GoTypeParentsKey, GoUnderlyingReferenceKey,
        };
        #[cfg(any(test, feature = "test-support"))]
        embedding_discovery_probe::literal_read();
        let mut worklist = vec![(start_type_id, 0usize)];
        let mut seen = std::collections::HashSet::from([start_type_id]);
        while let Some((current_type_id, depth)) = worklist.pop() {
            walk.step()?;
            let mut after_declaration = -1;
            loop {
                walk.check()?;
                let page_size = walk.session.scope_lookahead_limit().clamp(1, 64);
                let limit = i64::try_from(page_size).unwrap_or(64);
                let rows = match self.ready.go_selection::<GoTypeDeclarationOwnersForTypeId>(
                    &GoDeclarationOwnersKey {
                        mount,
                        type_id: current_type_id,
                        after_declaration,
                        limit,
                    },
                    walk.cancellation,
                ) {
                    Ok(rows) => rows,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        answer
                            .open_reasons
                            .push("literal owner discovery was cancelled");
                        return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => {
                        return Err(GoHierarchyExit::Store(error));
                    }
                };
                #[cfg(any(test, feature = "test-support"))]
                embedding_discovery_probe::literal_rows(rows.len(), page_size);
                let row_count = rows.len();
                #[cfg(any(test, feature = "test-support"))]
                embedding_discovery_probe::literal_work(row_count);
                for (declaration_id, semantic_key) in rows {
                    walk.step()?;
                    after_declaration = declaration_id;
                    if declaration_id == self_declaration_id {
                        continue;
                    }
                    if let Some(owner) = semantic_key {
                        queue.push_back(SemanticId::local(mount, owner));
                    } else {
                        answer
                            .open_reasons
                            .push("literal owner definition bridge is unavailable");
                    }
                }
                if row_count < page_size {
                    break;
                }
            }
            let has_alias = match self.ready.go_selection::<GoHasAliasOwnerForTypeId>(
                &GoUnderlyingReferenceKey {
                    mount,
                    type_id: current_type_id,
                },
                walk.cancellation,
            ) {
                Ok(value) => value,
                Err(super::go_world::GoReadError::Cancelled) => {
                    answer
                        .open_reasons
                        .push("literal owner discovery was cancelled");
                    return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
                }
                Err(super::go_world::GoReadError::Store(error)) => {
                    return Err(GoHierarchyExit::Store(error));
                }
            };
            #[cfg(any(test, feature = "test-support"))]
            embedding_discovery_probe::literal_work(1);
            if has_alias {
                answer
                    .open_reasons
                    .push("literal alias owner requires selected identity");
            }
            let mut after_type_id = -1;
            let mut after_ordinal = -1;
            loop {
                walk.check()?;
                let page_size = walk.session.scope_lookahead_limit().clamp(1, 64);
                let limit = i64::try_from(page_size).unwrap_or(64);
                let rows = match self.ready.go_selection::<GoParenthesizedParentTypes>(
                    &GoTypeParentsKey {
                        mount,
                        type_id: current_type_id,
                        after_type_id,
                        after_ordinal,
                        limit,
                    },
                    walk.cancellation,
                ) {
                    Ok(rows) => rows,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        answer
                            .open_reasons
                            .push("literal owner discovery was cancelled");
                        return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => {
                        return Err(GoHierarchyExit::Store(error));
                    }
                };
                let row_count = rows.len();
                #[cfg(any(test, feature = "test-support"))]
                embedding_discovery_probe::literal_work(row_count);
                for (parent_type_id, parent_kind, ordinal, has_sibling) in rows {
                    walk.step()?;
                    after_type_id = parent_type_id;
                    after_ordinal = ordinal;
                    if parent_kind != 8 {
                        continue;
                    }
                    if ordinal != 0 || has_sibling {
                        answer
                            .open_reasons
                            .push("literal owner wrapper shape is malformed");
                        continue;
                    }
                    if depth >= 32 {
                        answer
                            .open_reasons
                            .push("literal owner head exceeded its depth limit");
                        continue;
                    }
                    if seen.insert(parent_type_id) {
                        worklist.push((parent_type_id, depth + 1));
                    }
                }
                if row_count < page_size {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Visit each type that can promote a method declared on `receiver` in the
    /// active build world. `visit` may finish the walk early. The answer is
    /// true when the enumeration missed or could not decide a candidate.
    ///
    /// A visited type that shadows the method still expands: a type defined
    /// from it drops its methods and keeps the promoted ones.
    pub(super) fn go_visit_promoting_types(
        &self,
        context_id: i64,
        receiver: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
        mut visit: impl FnMut(
            SemanticId,
            Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
        ) -> Result<std::ops::ControlFlow<()>>,
    ) -> Result<bool> {
        let mut answer = GoDirectSubtypeAnswer {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: Vec::new(),
            open_reasons: Vec::new(),
            read_keys: GoHierarchyReadKeys::default(),
        };
        let walk = GoHierarchyWalk::new(cancellation, session);
        let mut finished = false;
        let outcome = self.go_walk_embedding_candidates(
            context_id,
            "go",
            &[receiver],
            &walk,
            &mut answer,
            &mut GoAnswerSpellingDeliveries::default(),
            |candidate, kind, _| {
                if candidate != receiver && visit(candidate, kind)?.is_break() {
                    finished = true;
                    return Err(GoHierarchyExit::Stopped(
                        GoHierarchyStopCause::BudgetExceeded,
                    ));
                }
                Ok(())
            },
            |_, _| {},
        );
        if cancellation.is_cancelled() || self.ready.inventory.selected_read_cancelled() {
            return Err(StoreError::cancelled(
                "Go promoting type walk was cancelled",
            ));
        }
        let stopped = match outcome {
            Ok(()) => false,
            Err(GoHierarchyExit::Stopped(_)) => !finished,
            Err(GoHierarchyExit::Store(error)) => return Err(error),
        };
        Ok(stopped
            || !answer.open.is_empty()
            || !answer.ambiguous.is_empty()
            || !answer.open_reasons.is_empty())
    }

    #[allow(clippy::too_many_arguments)]
    fn go_walk_embedding_candidates(
        &self,
        context_id: i64,
        source_role: &str,
        seeds: &[SemanticId],
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        deliveries: &mut GoAnswerSpellingDeliveries,
        mut visit: impl FnMut(
            SemanticId,
            Option<&crate::analyzer::resolution::GoMemberDeclarationKind>,
            &mut GoDirectSubtypeAnswer,
        ) -> GoHierarchyWalkResult<()>,
        mut on_pending: impl FnMut(SemanticId, &mut GoDirectSubtypeAnswer),
    ) -> GoHierarchyWalkResult<()> {
        let mut queue = std::collections::VecDeque::from(seeds.to_vec());
        let mut visited = std::collections::HashSet::new();
        let mut processed_wave = 0;
        let mut wave = Vec::new();
        let outcome = (|| -> GoHierarchyWalkResult<()> {
            let cancellation = walk.cancellation;
            while !queue.is_empty() {
                walk.check()?;
                wave.clear();
                processed_wave = 0;
                while wave.len() < 64 {
                    let Some(parent) = queue.pop_front() else {
                        break;
                    };
                    if visited.insert(parent) {
                        wave.push(parent);
                    }
                }
                if wave.is_empty() {
                    continue;
                }
                #[cfg(any(test, feature = "test-support"))]
                embedding_discovery_probe::batch();
                let Some(rows) = self
                    .ready
                    .typed_source()
                    .go_member_declarations(&wave, cancellation)?
                else {
                    answer.open.extend(wave.iter().copied());
                    answer
                        .open_reasons
                        .push("embedded candidate declarations are unavailable");
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                };
                let kinds = rows
                    .into_iter()
                    .map(|row| (row.definition, row.kind))
                    .collect::<std::collections::HashMap<_, _>>();
                for &parent in wave.iter() {
                    walk.step()?;
                    visit(parent, kinds.get(&parent), answer)?;
                    processed_wave += 1;
                }
                for &parent in wave.iter() {
                    walk.check()?;
                    let names = self.go_confirmed_alias_spellings(
                        context_id,
                        source_role,
                        parent,
                        walk,
                        answer,
                        deliveries,
                    )?;
                    self.go_embedding_subtypes_for_target(
                        context_id,
                        source_role,
                        parent,
                        &names,
                        walk,
                        answer,
                        &mut queue,
                    )?;
                    walk.check()?;
                    self.go_defined_type_copies(
                        context_id,
                        source_role,
                        parent,
                        &names,
                        walk,
                        answer,
                        &mut queue,
                        deliveries,
                    )?;
                    walk.check()?;
                    if let (Some(mount), Some(key)) = (parent.ordinal(), parent.local_key()) {
                        use crate::analyzer::store::selected_read::queries::go::{
                            GoAnonymousStructTypeId, MethodKey,
                        };
                        let method = MethodKey { mount, key };
                        let anonymous = match self
                            .ready
                            .go_selection::<GoAnonymousStructTypeId>(&method, walk.cancellation)
                        {
                            Ok(value) => value,
                            Err(super::go_world::GoReadError::Cancelled) => {
                                answer
                                    .open_reasons
                                    .push("literal owner discovery was cancelled");
                                return Err(GoHierarchyExit::Stopped(
                                    GoHierarchyStopCause::Cancelled,
                                ));
                            }
                            Err(super::go_world::GoReadError::Store(error)) => {
                                return Err(GoHierarchyExit::Store(error));
                            }
                        };
                        let Some((declaration_id, type_id)) = anonymous else {
                            continue;
                        };
                        self.go_literal_owner_candidates(
                            mount,
                            declaration_id,
                            type_id,
                            walk,
                            &mut queue,
                            answer,
                        )?;
                    }
                }
            }
            walk.check()?;
            Ok(())
        })();
        if let Err(GoHierarchyExit::Stopped(cause)) = outcome {
            let mut pending = std::collections::HashSet::new();
            for &parent in wave.iter().skip(processed_wave) {
                if pending.insert(parent) {
                    on_pending(parent, answer);
                }
            }
            for parent in queue {
                if !visited.contains(&parent) && pending.insert(parent) {
                    on_pending(parent, answer);
                }
            }
            return Err(GoHierarchyExit::Stopped(cause));
        }
        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn go_defined_type_copies(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        names: &[String],
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        copies_out: &mut std::collections::VecDeque<SemanticId>,
        deliveries: &mut GoAnswerSpellingDeliveries,
    ) -> GoHierarchyWalkResult<()> {
        for name in names {
            if let Some(entry) = walk
                .complete_underlying_by_spelling
                .borrow()
                .get(name)
                .cloned()
            {
                walk.step()?;
                if !deliveries.underlying_common.contains(name) {
                    answer
                        .read_keys
                        .names
                        .extend(entry.read_keys.iter().copied());
                    answer.open_reasons.extend_from_slice(&entry.open_reasons);
                    for &(owner, reason) in &entry.open_owners {
                        walk.step()?;
                        answer.open.push(owner);
                        answer.open_reasons.push(reason);
                        #[cfg(any(test, feature = "test-support"))]
                        embedding_discovery_probe::underlying_open_emit();
                    }
                    deliveries.underlying_common.insert(name.clone());
                }
                if let Some(copies) = entry.by_target.get(&target) {
                    for &(owner, generic) in copies {
                        walk.step()?;
                        if generic {
                            answer.open.push(owner);
                            answer
                                .open_reasons
                                .push("underlying generic type application is unsupported");
                        } else {
                            copies_out.push_back(owner);
                        }
                    }
                }
                continue;
            }
            let mut entry = GoSpellingUnderlyingCopies::default();
            self.go_defined_type_copies_uncached(
                context_id,
                source_role,
                target,
                name,
                walk,
                answer,
                copies_out,
                &mut entry,
            )?;
            walk.check()?;
            walk.complete_underlying_by_spelling
                .borrow_mut()
                .insert(name.clone(), std::rc::Rc::new(entry));
            deliveries.underlying_common.insert(name.clone());
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn go_defined_type_copies_uncached(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        name: &str,
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        copies_out: &mut std::collections::VecDeque<SemanticId>,
        entry: &mut GoSpellingUnderlyingCopies,
    ) -> GoHierarchyWalkResult<()> {
        use crate::analyzer::store::selected_read::queries::go::{
            GoUnderlyingOwnersForReference, GoUnderlyingOwnersKey, GoUnderlyingReferenceKeys,
            GoUnderlyingReferenceKeysKey,
        };
        let typed = self.ready.typed_source();
        let mut seen_copies = std::collections::HashSet::new();
        let mut seen_open_owners = std::collections::HashSet::new();
        let mut seen_open_reasons = std::collections::HashSet::new();
        let lookups = [
            crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Type,
                name,
            )
            .semantic(&self.ready.shared_names()),
        ];
        let Some(keys) = typed.go_lookup_read_keys(
            &lookups,
            TypedFactRelation::UnderlyingTypeNameLookup,
            walk.cancellation,
        )?
        else {
            answer
                .open_reasons
                .push("underlying type lookup key was cancelled");
            return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
        };
        entry.read_keys = keys;
        answer
            .read_keys
            .names
            .extend(entry.read_keys.iter().copied());
        let mut stopped = false;
        let mut callback =
            |page: &[crate::analyzer::store::resolution_typed::GoLookupCandidate]| {
                #[cfg(any(test, feature = "test-support"))]
                if embedding_discovery_probe::page_stop() {
                    walk.session.mark_exceeded(brokk_bifrost_core::analyzer::usages::receiver_analysis::ReceiverBudgetLimit::TotalWork);
                    stopped = true;
                    return Ok(false);
                }
                for candidate in page.iter().copied() {
                    if walk.step().is_err() {
                        answer
                            .open_reasons
                            .push("underlying type confirmation cancelled or exhausted its budget");
                        stopped = true;
                        return Ok(false);
                    }
                    #[cfg(any(test, feature = "test-support"))]
                    embedding_discovery_probe::source_role_read();
                    let file = match self.go_candidate_file(
                        context_id,
                        source_role,
                        candidate.mount,
                        walk.cancellation,
                    ) {
                        Ok(file) => file,
                        Err(super::go_world::GoReadError::Cancelled) => {
                            stopped = true;
                            answer
                                .open_reasons
                                .push("underlying candidate source role was cancelled");
                            return Ok(false);
                        }
                        Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                    };
                    if matches!(file, GoCandidateFile::Skipped) {
                        continue;
                    }
                    if matches!(file, GoCandidateFile::Unavailable) {
                        answer
                            .open_reasons
                            .push("underlying candidate source role is unavailable");
                        if seen_open_reasons
                            .insert("underlying candidate source role is unavailable")
                        {
                            entry
                                .open_reasons
                                .push("underlying candidate source role is unavailable");
                        }
                        continue;
                    }
                    let mount = candidate.mount.get();
                    let mut after_key = -1;
                    loop {
                        if walk.check().is_err() {
                            answer.open_reasons.push(
                                "underlying type confirmation cancelled or exhausted its budget",
                            );
                            stopped = true;
                            return Ok(false);
                        }
                        let ref_page_size = walk.session.scope_lookahead_limit().clamp(1, 64);
                        let ref_limit = i64::try_from(ref_page_size).unwrap_or(64);
                        let references = match self.ready.go_selection::<GoUnderlyingReferenceKeys>(
                            &GoUnderlyingReferenceKeysKey {
                                mount,
                                identity_id: candidate.identity_id,
                                after_key,
                                limit: ref_limit,
                            },
                            walk.cancellation,
                        ) {
                            Ok(rows) => rows,
                            Err(super::go_world::GoReadError::Cancelled) => {
                                answer
                                    .open_reasons
                                    .push("underlying type discovery was cancelled");
                                stopped = true;
                                return Ok(false);
                            }
                            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
                        };
                        let reference_count = references.len();
                        for reference in references {
                            if walk.step().is_err() {
                                answer.open_reasons.push(
                                    "underlying type confirmation cancelled or exhausted its budget",
                                );
                                stopped = true;
                                return Ok(false);
                            }
                            after_key = i64::from(reference);
                            let mut after_slot = -1;
                            let mut after_definition = -1;
                            loop {
                                if walk.check().is_err() {
                                    answer.open_reasons.push(
                                        "underlying type confirmation cancelled or exhausted its budget",
                                    );
                                    stopped = true;
                                    return Ok(false);
                                }
                                let owner_page_size =
                                    walk.session.scope_lookahead_limit().clamp(1, 64);
                                let owner_limit = i64::try_from(owner_page_size).unwrap_or(64);
                                let rows = match self
                                    .ready
                                    .go_selection::<GoUnderlyingOwnersForReference>(
                                        &GoUnderlyingOwnersKey {
                                            mount,
                                            reference,
                                            after_slot,
                                            after_definition,
                                            limit: owner_limit,
                                        },
                                        walk.cancellation,
                                    ) {
                                    Ok(rows) => rows,
                                    Err(super::go_world::GoReadError::Cancelled) => {
                                        answer
                                            .open_reasons
                                            .push("underlying type discovery was cancelled");
                                        stopped = true;
                                        return Ok(false);
                                    }
                                    Err(super::go_world::GoReadError::Store(error)) => {
                                        return Err(error);
                                    }
                                };
                                let row_count = rows.len();
                                #[cfg(any(test, feature = "test-support"))]
                                embedding_discovery_probe::underlying_rows(
                                    row_count,
                                    owner_page_size,
                                );
                                for (slot, key, generic) in rows {
                                    if walk.step().is_err() {
                                        answer.open_reasons.push(
                                            "underlying type confirmation cancelled or exhausted its budget",
                                        );
                                        stopped = true;
                                        return Ok(false);
                                    }
                                    after_slot = i64::from(slot);
                                    after_definition = i64::from(key);
                                    let owner = SemanticId::local(mount, key);
                                    #[cfg(any(test, feature = "test-support"))]
                                    embedding_discovery_probe::reference_read();
                                    if walk.cancellation.is_cancelled() {
                                        answer
                                            .open_reasons
                                            .push("underlying type reference was cancelled");
                                        stopped = true;
                                        return Ok(false);
                                    }
                                    match self.go_alias_chain_terminal(
                                        context_id,
                                        source_role,
                                        SemanticId::local(mount, reference),
                                        walk,
                                    ) {
                                        Ok(Ok(GoAliasTerminal::Selected(
                                            terminal,
                                            pointer,
                                            alias_generic,
                                        ))) => {
                                            if !pointer {
                                                let generic = generic || alias_generic;
                                                if seen_copies.insert((terminal, owner, generic)) {
                                                    entry
                                                        .by_target
                                                        .entry(terminal)
                                                        .or_default()
                                                        .push((owner, generic));
                                                    if terminal == target {
                                                        if generic {
                                                            answer.open.push(owner);
                                                            answer.open_reasons.push(
                                                                "underlying generic type application is unsupported",
                                                            );
                                                        } else {
                                                            copies_out.push_back(owner);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Ok(Ok(
                                            GoAliasTerminal::Universe(_)
                                            | GoAliasTerminal::StructuralNonMatch,
                                        )) => {}
                                        Ok(Err(reason)) => {
                                            if seen_open_owners.insert((owner, reason)) {
                                                entry.open_owners.push((owner, reason));
                                                answer.open.push(owner);
                                                answer.open_reasons.push(reason);
                                                #[cfg(any(test, feature = "test-support"))]
                                                embedding_discovery_probe::underlying_open_emit();
                                            }
                                        }
                                        Err(GoHierarchyExit::Store(error)) => return Err(error),
                                        Err(GoHierarchyExit::Stopped(_)) => {
                                            stopped = true;
                                            answer.open_reasons.push(
                                                "underlying type confirmation cancelled or exhausted its budget",
                                            );
                                            return Ok(false);
                                        }
                                    }
                                }
                                if row_count < owner_page_size {
                                    break;
                                }
                            }
                        }
                        if reference_count < ref_page_size {
                            break;
                        }
                    }
                }
                Ok(true)
            };
        #[cfg(any(test, feature = "test-support"))]
        let outcome = if let Some(limit) = embedding_discovery_probe::page_limit() {
            typed.visit_go_underlying_type_name_candidate_pages(
                &lookups,
                walk.cancellation,
                walk.session,
                &mut TypedFactPageVisitor::with_maximum_rows(&mut callback, limit),
            )?
        } else {
            typed.visit_go_underlying_type_name_candidate_pages(
                &lookups,
                walk.cancellation,
                walk.session,
                &mut TypedFactPageVisitor::new(&mut callback),
            )?
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let outcome = typed.visit_go_underlying_type_name_candidate_pages(
            &lookups,
            walk.cancellation,
            walk.session,
            &mut TypedFactPageVisitor::new(&mut callback),
        )?;
        if let Err(cause) = walk.finish_visit(stopped, &outcome) {
            answer
                .open_reasons
                .push("underlying type seek cancelled or exhausted its budget");
            return Err(cause);
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn go_two_underlying_answers_for_test(
        &self,
        context_id: i64,
        target: SemanticId,
        name: &str,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<[GoDirectSubtypeAnswer; 2]> {
        fn empty_answer() -> GoDirectSubtypeAnswer {
            GoDirectSubtypeAnswer {
                edges: Vec::new(),
                ambiguous: Vec::new(),
                open: Vec::new(),
                open_reasons: Vec::new(),
                read_keys: GoHierarchyReadKeys::default(),
            }
        }
        let walk = GoHierarchyWalk::new(cancellation, session);
        let mut answers = [empty_answer(), empty_answer()];
        let mut copies = [
            std::collections::VecDeque::new(),
            std::collections::VecDeque::new(),
        ];
        for index in 0..2 {
            let mut deliveries = GoAnswerSpellingDeliveries::default();
            match self.go_defined_type_copies(
                context_id,
                "go",
                target,
                &[name.to_owned()],
                &walk,
                &mut answers[index],
                &mut copies[index],
                &mut deliveries,
            ) {
                Ok(()) => {}
                Err(GoHierarchyExit::Stopped(_)) => {
                    answers[index]
                        .open_reasons
                        .push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                    break;
                }
                Err(GoHierarchyExit::Store(error)) => return Err(error),
            }
            answers[index].edges.extend(copies[index].drain(..));
        }
        Ok(answers)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn go_discover_embedding_subtypes(
        &self,
        context_id: i64,
        source_role: &str,
        seeds: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoEmbeddingSubtypeDiscovery> {
        let mut answer = GoDirectSubtypeAnswer {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: Vec::new(),
            open_reasons: Vec::new(),
            read_keys: GoHierarchyReadKeys::default(),
        };
        let candidates = std::cell::RefCell::new(Vec::new());
        let mut kinds = std::collections::HashMap::new();
        let mut result = || -> GoHierarchyWalkResult<()> {
            let walk = GoHierarchyWalk::new(cancellation, session);
            self.go_record_hierarchy_selection_coverage(
                context_id,
                source_role,
                &mut answer,
                &walk,
            )?;
            self.go_walk_embedding_candidates(
                context_id,
                source_role,
                seeds,
                &walk,
                &mut answer,
                &mut GoAnswerSpellingDeliveries::default(),
                |parent, kind, _| {
                    candidates.borrow_mut().push(parent);
                    if let Some(kind) = kind {
                        kinds.insert(parent, kind.clone());
                    }
                    Ok(())
                },
                |parent, _| candidates.borrow_mut().push(parent),
            )
        };
        match result() {
            Ok(()) => Ok(GoEmbeddingSubtypeDiscovery {
                candidates: candidates.into_inner(),
                kinds,
                answer,
            }),
            Err(GoHierarchyExit::Stopped(cause)) => {
                answer.open_reasons.push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                answer.open_reasons.push(match cause {
                    GoHierarchyStopCause::Cancelled => "hierarchy request cancelled",
                    GoHierarchyStopCause::BudgetExceeded => "hierarchy budget exceeded",
                    GoHierarchyStopCause::SessionUnavailable => "hierarchy session unavailable",
                });
                Ok(GoEmbeddingSubtypeDiscovery {
                    candidates: candidates.into_inner(),
                    kinds,
                    answer,
                })
            }
            Err(GoHierarchyExit::Store(error)) => Err(error),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn go_defined_type_copies_for_test(
        &self,
        context_id: i64,
        target: SemanticId,
        name: &str,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<(Vec<SemanticId>, Vec<&'static str>)> {
        let mut answer = GoDirectSubtypeAnswer {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: Vec::new(),
            open_reasons: Vec::new(),
            read_keys: GoHierarchyReadKeys::default(),
        };
        let walk = GoHierarchyWalk::new(cancellation, session);
        let mut copies = std::collections::VecDeque::new();
        match self.go_defined_type_copies(
            context_id,
            "go",
            target,
            &[name.to_owned()],
            &walk,
            &mut answer,
            &mut copies,
            &mut GoAnswerSpellingDeliveries::default(),
        ) {
            Ok(()) | Err(GoHierarchyExit::Stopped(_)) => {}
            Err(GoHierarchyExit::Store(error)) => return Err(error),
        }
        Ok((copies.into_iter().collect(), answer.open_reasons))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn go_discover_embedding_subtypes_for_test(
        &self,
        context_id: i64,
        source_role: &str,
        seeds: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<(Vec<SemanticId>, usize)> {
        let result = self.go_discover_embedding_subtypes(
            context_id,
            source_role,
            seeds,
            cancellation,
            session,
        )?;
        let _ = &result.answer;
        let seed_set: std::collections::HashSet<_> = seeds.iter().copied().collect();
        let descendants = result
            .candidates
            .into_iter()
            .filter(|id| !seed_set.contains(id))
            .collect();
        Ok((
            descendants,
            result.kinds.len().saturating_sub(seed_set.len()),
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn go_embedding_discovery_with_reasons_for_test(
        &self,
        context_id: i64,
        source_role: &str,
        seeds: &[SemanticId],
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<(Vec<SemanticId>, Vec<&'static str>)> {
        let result = self.go_discover_embedding_subtypes(
            context_id,
            source_role,
            seeds,
            cancellation,
            session,
        )?;
        let seed_set: std::collections::HashSet<_> = seeds.iter().copied().collect();
        let descendants = result
            .candidates
            .into_iter()
            .filter(|id| !seed_set.contains(id))
            .collect();
        Ok((descendants, result.answer.open_reasons))
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn go_embedding_subtypes_for_test(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSubtypeAnswer> {
        let mut answer = GoDirectSubtypeAnswer {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: Vec::new(),
            open_reasons: Vec::new(),
            read_keys: GoHierarchyReadKeys::default(),
        };
        let result = {
            let walk = GoHierarchyWalk::new(cancellation, session);
            self.go_embedding_subtypes_walk(context_id, source_role, target, &walk, &mut answer)
        };
        match result {
            Ok(()) => Ok(answer),
            Err(GoHierarchyExit::Store(error)) => Err(error),
            Err(GoHierarchyExit::Stopped(cause)) => {
                answer.open_reasons.push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                answer.open_reasons.push(match cause {
                    GoHierarchyStopCause::Cancelled => "hierarchy request cancelled",
                    GoHierarchyStopCause::BudgetExceeded => "hierarchy budget exceeded",
                    GoHierarchyStopCause::SessionUnavailable => "hierarchy session unavailable",
                });
                Ok(answer)
            }
        }
    }

    fn go_embedding_subtypes_walk(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
    ) -> GoHierarchyWalkResult<()> {
        let mut edges_out = std::collections::VecDeque::new();
        let outcome = (|| -> GoHierarchyWalkResult<()> {
            walk.check()?;
            self.go_record_hierarchy_selection_coverage(context_id, source_role, answer, walk)?;
            let names = self.go_confirmed_alias_spellings(
                context_id,
                source_role,
                target,
                walk,
                answer,
                &mut GoAnswerSpellingDeliveries::default(),
            )?;
            self.go_embedding_subtypes_for_target(
                context_id,
                source_role,
                target,
                &names,
                walk,
                answer,
                &mut edges_out,
            )?;
            walk.check()?;
            Ok(())
        })();
        answer.edges.extend(edges_out);
        answer.edges.sort_unstable();
        answer.edges.dedup();
        answer.ambiguous.sort_unstable();
        answer.ambiguous.dedup();
        answer.open.sort_unstable();
        answer.open.dedup();
        outcome
    }

    fn go_record_hierarchy_selection_coverage(
        &self,
        context_id: i64,
        source_role: &str,
        answer: &mut GoDirectSubtypeAnswer,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<()> {
        #[cfg(any(test, feature = "test-support"))]
        embedding_discovery_probe::coverage();
        answer.read_keys.coverage = Some(GoHierarchyCoverageReadKey {
            context_id,
            selection_fingerprint: self.ready.inventory.fingerprint(),
        });
        if let Some(reason) = self
            .go_walk_selection_coverage(context_id, source_role, walk)?
            .incomplete_reason()
        {
            answer.open_reasons.push(reason);
        }
        Ok(())
    }
    fn go_walk_selection_coverage(
        &self,
        context_id: i64,
        source_role: &str,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<super::go_context::GoHierarchySelectionCoverage> {
        self.go_selection_coverage(context_id, source_role, walk.cancellation)
            .map_err(|error| match error {
                super::go_world::GoReadError::Cancelled => {
                    GoHierarchyExit::Stopped(walk.stop_cause())
                }
                super::go_world::GoReadError::Store(error) => GoHierarchyExit::Store(error),
            })
    }

    fn go_inverse_alias_head(
        &self,
        mount: u32,
        mut type_id: i64,
        alias_semantic_key: Option<u32>,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<GoInverseAliasHead> {
        use crate::analyzer::store::selected_read::queries::go::{
            GoAliasSourceTypeNode, GoUnderlyingReferenceKey,
        };
        let mut seen = std::collections::HashSet::new();
        let mut depth = 0usize;
        let mut generic_hops = 0usize;
        loop {
            walk.step()?;
            if !seen.insert(type_id) {
                return Ok(GoInverseAliasHead::Open(
                    "alias target shape is invalid or unsupported",
                ));
            }
            #[cfg(any(test, feature = "test-support"))]
            embedding_discovery_probe::alias_head_read();
            let node = match self.ready.go_selection::<GoAliasSourceTypeNode>(
                &GoUnderlyingReferenceKey { mount, type_id },
                walk.cancellation,
            ) {
                Ok(node) => node,
                Err(super::go_world::GoReadError::Cancelled) => {
                    return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
                }
                Err(super::go_world::GoReadError::Store(error)) => {
                    return Err(GoHierarchyExit::Store(error));
                }
            };
            let Some((kind, child1, element, multiple, name)) = node else {
                return Ok(GoInverseAliasHead::Open(
                    "alias target shape is invalid or unsupported",
                ));
            };
            match kind {
                0 => {
                    return Ok(match (name, depth <= 32) {
                        (Some(name), true) => GoInverseAliasHead::Named(name),
                        (Some(name), false) => GoInverseAliasHead::DeepNamed(name),
                        (None, _) => {
                            GoInverseAliasHead::Open("alias target shape is invalid or unsupported")
                        }
                    });
                }
                1 => match child1 {
                    Some(next) => {
                        type_id = next;
                        depth += 1;
                    }
                    None => {
                        return Ok(GoInverseAliasHead::Open(
                            "alias target shape is invalid or unsupported",
                        ));
                    }
                },
                7 => match child1 {
                    Some(next) => {
                        type_id = next;
                        depth += 1;
                        generic_hops += 1;
                    }
                    None => {
                        return Ok(GoInverseAliasHead::Open(
                            "alias target shape is invalid or unsupported",
                        ));
                    }
                },
                8 => match (element, multiple) {
                    (Some(next), false) => {
                        type_id = next;
                        depth += 1;
                    }
                    _ => {
                        return Ok(GoInverseAliasHead::Open(
                            "alias target shape is invalid or unsupported",
                        ));
                    }
                },
                2..=6 | 12 | 13 => return Ok(GoInverseAliasHead::NonNamed),
                14 => {
                    if generic_hops == 0
                        && let Some(key) = alias_semantic_key
                        && self.go_opaque_alias_is_complete_function(
                            SemanticId::local(mount, key),
                            walk,
                        )?
                    {
                        return Ok(GoInverseAliasHead::NonNamed);
                    }
                    if depth > 32 {
                        return Ok(GoInverseAliasHead::Open(
                            "alias target head exceeded its depth limit",
                        ));
                    }
                    return Ok(GoInverseAliasHead::Open(
                        "alias target has opaque or unsupported shape",
                    ));
                }
                _ => {
                    return Ok(GoInverseAliasHead::Open(
                        "alias target shape is invalid or unsupported",
                    ));
                }
            }
        }
    }

    fn go_mount_flag<
        Q: crate::analyzer::store::selected_read::SelectionQuery<Params = u32, Answer = bool>,
    >(
        &self,
        mount: u32,
        walk: &GoHierarchyWalk<'_>,
        flags: &GoMountFlags,
    ) -> GoHierarchyWalkResult<bool> {
        if let Some(flag) = flags.borrow().get(&mount) {
            return Ok(*flag);
        }
        let flag = self
            .ready
            .go_selection::<Q>(&mount, walk.cancellation)
            .map_err(|error| match error {
                super::go_world::GoReadError::Cancelled => {
                    GoHierarchyExit::Stopped(walk.stop_cause())
                }
                super::go_world::GoReadError::Store(error) => GoHierarchyExit::Store(error),
            })?;
        flags.borrow_mut().insert(mount, flag);
        Ok(flag)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_confirmed_alias_spellings(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        deliveries: &mut GoAnswerSpellingDeliveries,
    ) -> GoHierarchyWalkResult<Vec<String>> {
        use crate::analyzer::store::selected_read::queries::go::{
            GoBlobAliasesKey, GoBlobAliasesPage, GoHasLocalAlias,
        };
        let name = match self.go_point_type_name(target, walk.cancellation) {
            Ok(name) => name,
            Err(error) if error.is_cancelled() => {
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            }
            Err(error) => return Err(GoHierarchyExit::Store(error)),
        };
        let Some(name) = name else {
            walk.check()?;
            answer
                .open_reasons
                .push("interface method has no declaring interface identity");
            return Ok(Vec::new());
        };
        let support =
            self.go_type_supports_effective(context_id, source_role, target, walk.cancellation)?;
        walk.check()?;
        if support != GoTypeSupport::Supported {
            answer
                .open_reasons
                .push("target has no selected declaration identity");
            return Ok(Vec::new());
        }
        let typed = self.ready.typed_source();
        let connection = self.ready.inventory.connection();
        let mut names = vec![name.clone()];
        let mut name_set = std::collections::HashSet::from([name]);
        let mut inspected = std::collections::HashSet::new();
        let mut next_name = 0;
        while next_name < names.len() {
            walk.step()?;
            let sought = names[next_name].clone();
            next_name += 1;
            if let Some(entry) = walk
                .complete_alias_by_spelling
                .borrow()
                .get(&sought)
                .cloned()
            {
                if !deliveries.alias_common.contains(&sought) {
                    answer
                        .read_keys
                        .names
                        .extend(entry.read_keys.iter().copied());
                    answer.open_reasons.extend_from_slice(&entry.open_reasons);
                }
                if let Some(bucket) = entry.by_target.get(&target) {
                    for alias_name in &bucket.names {
                        walk.step()?;
                        if !name_set.contains(alias_name) {
                            if names.len() >= 64 {
                                answer
                                    .open_reasons
                                    .push("alias inverse closure exceeded its budget");
                                return Ok(names);
                            }
                            name_set.insert(alias_name.clone());
                            names.push(alias_name.clone());
                            #[cfg(any(test, feature = "test-support"))]
                            embedding_discovery_probe::alias_name(names.len());
                        }
                    }
                    if bucket.overflowed {
                        answer
                            .open_reasons
                            .push("alias inverse closure exceeded its budget");
                        return Ok(names);
                    }
                }
                deliveries.alias_common.insert(sought.clone());
                continue;
            }
            let mut entry = GoSpellingAliasTargets::default();
            let mut seen_target_names: std::collections::HashMap<
                SemanticId,
                std::collections::HashSet<String>,
            > = std::collections::HashMap::new();
            let mut seen_open_reasons = std::collections::HashSet::new();
            let lookup = crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
                Language::Go,
                ResolutionNamespace::Type,
                &sought,
            )
            .semantic(&self.ready.shared_names());
            match typed.go_lookup_read_keys(
                &[lookup],
                TypedFactRelation::AliasTargetLookup,
                walk.cancellation,
            )? {
                Some(keys) => {
                    entry.read_keys = keys;
                    answer
                        .read_keys
                        .names
                        .extend(entry.read_keys.iter().copied());
                }
                None => {
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                }
            }
            let mut candidates = Vec::new();
            let mut stopped = false;
            let mut callback =
                |page: &[crate::analyzer::store::resolution_typed::GoLookupCandidate]| {
                    if walk.step().is_err() {
                        stopped = true;
                        return Ok(false);
                    }
                    candidates.extend_from_slice(page);
                    Ok(true)
                };
            let outcome = typed.visit_go_alias_target_candidate_pages(
                &[lookup],
                walk.cancellation,
                walk.session,
                &mut TypedFactPageVisitor::new(&mut callback),
            )?;
            walk.finish_visit(stopped, &outcome)?;
            for candidate in candidates {
                walk.step()?;
                let file = match self.go_candidate_file(
                    context_id,
                    source_role,
                    candidate.mount,
                    walk.cancellation,
                ) {
                    Ok(file) => file,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => {
                        return Err(GoHierarchyExit::Store(error));
                    }
                };
                if matches!(file, GoCandidateFile::Skipped) {
                    continue;
                }
                if matches!(file, GoCandidateFile::Unavailable) {
                    answer
                        .open_reasons
                        .push("alias candidate source role is unavailable");
                    if seen_open_reasons.insert("alias candidate source role is unavailable") {
                        entry
                            .open_reasons
                            .push("alias candidate source role is unavailable");
                    }
                    continue;
                }
                let mount = candidate.mount.get();
                let heads = if let Some(cached) = walk
                    .complete_mount_alias_heads
                    .borrow()
                    .get(&mount)
                    .cloned()
                {
                    cached
                } else {
                    let mut heads = GoMountAliasHeads::default();
                    let mut after_declaration = -1;
                    loop {
                        walk.check()?;
                        let page_size = walk.session.scope_lookahead_limit().clamp(1, 64);
                        let limit = i64::try_from(page_size).unwrap_or(64);
                        let aliases = match self.ready.go_selection::<GoBlobAliasesPage>(
                            &GoBlobAliasesKey {
                                mount,
                                after_declaration,
                                limit,
                            },
                            walk.cancellation,
                        ) {
                            Ok(rows) => rows,
                            Err(super::go_world::GoReadError::Cancelled) => {
                                return Err(GoHierarchyExit::Stopped(
                                    GoHierarchyStopCause::Cancelled,
                                ));
                            }
                            Err(super::go_world::GoReadError::Store(error)) => {
                                return Err(GoHierarchyExit::Store(error));
                            }
                        };
                        let row_count = aliases.len();
                        for (declaration_id, alias_name, target_type_id, semantic_key) in aliases {
                            walk.step()?;
                            after_declaration = declaration_id;
                            let Some(type_id) = target_type_id else {
                                heads
                                    .unknown_open_reason
                                    .get_or_insert("alias target shape is invalid or unsupported");
                                continue;
                            };
                            match self.go_inverse_alias_head(mount, type_id, semantic_key, walk)? {
                                GoInverseAliasHead::Named(terminal) => {
                                    heads.by_spelling.entry(terminal).or_default().push((
                                        declaration_id,
                                        alias_name,
                                        type_id,
                                    ));
                                }
                                GoInverseAliasHead::DeepNamed(terminal) => {
                                    heads.deep_spellings.insert(terminal);
                                }
                                GoInverseAliasHead::NonNamed => {}
                                GoInverseAliasHead::Open(reason) => {
                                    heads.unknown_open_reason.get_or_insert(reason);
                                }
                            }
                        }
                        if row_count < page_size {
                            break;
                        }
                    }
                    let heads = std::rc::Rc::new(heads);
                    walk.complete_mount_alias_heads
                        .borrow_mut()
                        .insert(mount, std::rc::Rc::clone(&heads));
                    heads
                };
                // Go marks function-local aliases as block_local_item but omits
                // them from source_go_aliases. A package alias with the same
                // target can satisfy the mount nomination and mask them (#22564).
                if self.go_mount_flag::<GoHasLocalAlias>(mount, walk, &walk.has_local_alias)?
                    && seen_open_reasons.insert(GO_LOCAL_ALIAS_GAP)
                {
                    answer.open_reasons.push(GO_LOCAL_ALIAS_GAP);
                    entry.open_reasons.push(GO_LOCAL_ALIAS_GAP);
                }
                if !heads.by_spelling.contains_key(&sought)
                    && !heads.deep_spellings.contains(&sought)
                    && heads.unknown_open_reason.is_none()
                {
                    let reason = "alias nominee has no selected alias declaration";
                    answer.open_reasons.push(reason);
                    if seen_open_reasons.insert(reason) {
                        entry.open_reasons.push(reason);
                    }
                }
                if let Some(aliases) = heads.by_spelling.get(&sought) {
                    for (declaration_id, alias_name, type_id) in aliases {
                        walk.step()?;
                        if !inspected.insert((candidate.mount, *declaration_id)) {
                            continue;
                        }
                        let mut statement =
                            connection.prepare_cached(GO_EMBEDDED_REFERENCE_SQL.as_str())?;
                        let sites = statement
                            .query_map(params![candidate.blob_id, type_id], |row| {
                                row.get::<_, u32>(0)
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        drop(statement);
                        walk.check()?;
                        let [site] = sites.as_slice() else {
                            answer
                                .open_reasons
                                .push("alias nominee has no unique selected native reference");
                            if seen_open_reasons
                                .insert("alias nominee has no unique selected native reference")
                            {
                                entry
                                    .open_reasons
                                    .push("alias nominee has no unique selected native reference");
                            }
                            continue;
                        };
                        let reference = SemanticId::local(mount, *site);
                        match self.go_alias_chain_terminal(
                            context_id,
                            source_role,
                            reference,
                            walk,
                        )? {
                            Ok(GoAliasTerminal::Selected(terminal, _, _)) => {
                                let bucket = entry.by_target.entry(terminal).or_default();
                                if !bucket.overflowed {
                                    let seen = seen_target_names.entry(terminal).or_default();
                                    if !seen.contains(alias_name) {
                                        if bucket.names.len() < 64 {
                                            seen.insert(alias_name.clone());
                                            bucket.names.push(alias_name.clone());
                                        } else {
                                            bucket.overflowed = true;
                                            seen.clear();
                                        }
                                    }
                                }
                                if terminal == target && !name_set.contains(alias_name) {
                                    if names.len() >= 64 {
                                        answer
                                            .open_reasons
                                            .push("alias inverse closure exceeded its budget");
                                        return Ok(names);
                                    }
                                    name_set.insert(alias_name.clone());
                                    names.push(alias_name.clone());
                                    #[cfg(any(test, feature = "test-support"))]
                                    embedding_discovery_probe::alias_name(names.len());
                                }
                            }
                            Ok(
                                GoAliasTerminal::Universe(_) | GoAliasTerminal::StructuralNonMatch,
                            ) => {}
                            Err(reason) => {
                                answer.open_reasons.push(reason);
                                if seen_open_reasons.insert(reason) {
                                    entry.open_reasons.push(reason);
                                }
                            }
                        }
                    }
                }
                if heads.deep_spellings.contains(&sought) {
                    answer
                        .open_reasons
                        .push("alias target head exceeded its depth limit");
                    if seen_open_reasons.insert("alias target head exceeded its depth limit") {
                        entry
                            .open_reasons
                            .push("alias target head exceeded its depth limit");
                    }
                }
                if let Some(reason) = heads.unknown_open_reason {
                    answer.open_reasons.push(reason);
                    if seen_open_reasons.insert(reason) {
                        entry.open_reasons.push(reason);
                    }
                }
            }
            walk.check()?;
            walk.complete_alias_by_spelling
                .borrow_mut()
                .insert(sought.clone(), std::rc::Rc::new(entry));
            deliveries.alias_common.insert(sought.clone());
        }
        walk.check()?;
        Ok(names)
    }

    #[allow(clippy::too_many_arguments)]
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_embedding_subtypes_for_target(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        names: &[String],
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSubtypeAnswer,
        edges_out: &mut std::collections::VecDeque<SemanticId>,
    ) -> GoHierarchyWalkResult<()> {
        #[cfg(any(test, feature = "test-support"))]
        embedding_discovery_probe::target(target);
        (|| -> GoHierarchyWalkResult<()> {
            let typed = self.ready.typed_source();
            let connection = self.ready.inventory.connection();
            let lookups = names
                .iter()
                .map(|name| {
                    crate::analyzer::resolution::ResolutionLookupSemanticRecipe::new(
                        Language::Go,
                        ResolutionNamespace::Type,
                        name,
                    )
                    .semantic(&self.ready.shared_names())
                })
                .collect::<Vec<_>>();
            let mut names_by_identity = std::collections::HashMap::new();
            match typed.go_lookup_read_keys(
                &lookups,
                TypedFactRelation::EmbeddedTypeLookup,
                walk.cancellation,
            )? {
                Some(keys) => {
                    for (name, key) in names.iter().zip(&keys) {
                        if let Some(identity_id) = key.identity_id {
                            names_by_identity.insert(identity_id, name.as_str());
                        }
                    }
                    answer.read_keys.names.extend(keys);
                }
                None => {
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                }
            }
            let mut candidates = Vec::new();
            let mut stopped = false;
            let mut callback =
                |page: &[crate::analyzer::store::resolution_typed::GoLookupCandidate]| {
                    if walk.step().is_err() {
                        stopped = true;
                        return Ok(false);
                    }
                    candidates.extend_from_slice(page);
                    Ok(true)
                };
            let outcome = typed.visit_go_embedded_type_candidate_pages(
                &lookups,
                walk.cancellation,
                walk.session,
                &mut TypedFactPageVisitor::new(&mut callback),
            )?;
            walk.finish_visit(stopped, &outcome)?;
            for candidate in candidates {
                walk.step()?;
                let file = match self.go_candidate_file(
                    context_id,
                    source_role,
                    candidate.mount,
                    walk.cancellation,
                ) {
                    Ok(file) => file,
                    Err(super::go_world::GoReadError::Cancelled) => {
                        return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                    }
                    Err(super::go_world::GoReadError::Store(error)) => {
                        return Err(GoHierarchyExit::Store(error));
                    }
                };
                match file {
                    GoCandidateFile::Readable(_) => {}
                    GoCandidateFile::Skipped => continue,
                    GoCandidateFile::Unavailable => {
                        answer
                            .open_reasons
                            .push("candidate source role is unavailable");
                        continue;
                    }
                }
                let Some(spelled) = names_by_identity.get(&candidate.identity_id) else {
                    answer
                        .open_reasons
                        .push("embedded nomination has no selected lookup name");
                    continue;
                };
                let mut statement =
                    connection.prepare_cached(GO_INVERSE_EMBEDDING_OWNERS_SQL.as_str())?;
                let mut owners = statement.query(params![candidate.blob_id, spelled])?;
                let mut has_owner = false;
                while let Some(row) = owners.next()? {
                    walk.step()?;
                    has_owner = true;
                    let key = row.get::<_, u32>(0)?;
                    let owner = SemanticId::local(candidate.mount.get(), key);
                    let mut forward = GoDirectSupertypeAnswer {
                        parents: Vec::new(),
                        open_reasons: Vec::new(),
                        forward_satisfaction_enumerated: false,
                        forward_open_reasons: Vec::new(),
                    };
                    if let Err(exit) = self.go_direct_embeddings_walk(
                        context_id,
                        source_role,
                        owner,
                        walk,
                        &mut forward,
                    ) {
                        if matches!(exit, GoHierarchyExit::Stopped(_)) {
                            let mut confirmed = false;
                            for parent in &forward.parents {
                                if parent.targets.contains(&target) {
                                    confirmed = true;
                                    if parent.targets.len() == 1 && parent.open_reason.is_none() {
                                        edges_out.push_back(owner);
                                    } else {
                                        answer.ambiguous.push(owner);
                                    }
                                }
                            }
                            if !confirmed {
                                answer.open.push(owner);
                            }
                        }
                        return Err(exit);
                    }
                    // The inverse query enumerates structural satisfaction itself;
                    // only an embedding gap makes this confirmation incomplete.
                    if !forward.embeddings_complete() {
                        answer.open.push(owner);
                    }
                    for parent in &forward.parents {
                        if parent.targets.contains(&target) {
                            if parent.targets.len() == 1 && parent.open_reason.is_none() {
                                edges_out.push_back(owner);
                            } else {
                                answer.ambiguous.push(owner);
                            }
                        }
                    }
                }
                if !has_owner {
                    answer
                        .open_reasons
                        .push("embedded nominee has no selected owner declaration");
                } else if !answer.open_reasons.contains(&GO_LOCAL_ALIAS_GAP) {
                    // A literal alias has no named alias target. Its embedding
                    // may nominate an anonymous struct or share a name with
                    // another owner. Only a type in the same local scope can
                    // use that alias, so check for non-file types before
                    // searching all declarations in the selected blob.
                    use crate::analyzer::store::selected_read::queries::go::{
                        GoHasLocalAlias, GoHasNonFileType,
                    };
                    let mount = candidate.mount.get();
                    if self.go_mount_flag::<GoHasNonFileType>(
                        mount,
                        walk,
                        &walk.has_non_file_type,
                    )? && self.go_mount_flag::<GoHasLocalAlias>(
                        mount,
                        walk,
                        &walk.has_local_alias,
                    )? {
                        answer.open_reasons.push(GO_LOCAL_ALIAS_GAP);
                    }
                }
            }
            walk.check()
        })()
    }

    /// Direct embedded descendants and interface implementers in the selected Go context.
    /// A type is a structural subtype when it (form 0) or a pointer to it
    /// (form 1) satisfies the interface. Method families use the same rule.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    pub fn go_direct_subtypes(
        &self,
        context_id: i64,
        source_role: &str,
        target: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSubtypeAnswer> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        let cancellation = &effective;
        let mut answer = GoDirectSubtypeAnswer {
            edges: Vec::new(),
            ambiguous: Vec::new(),
            open: Vec::new(),
            open_reasons: Vec::new(),
            read_keys: GoHierarchyReadKeys::default(),
        };
        let walk = GoHierarchyWalk::new(cancellation, session);
        let outcome = (|| -> GoHierarchyWalkResult<()> {
            walk.check()?;
            if let Some(reason) = go_hierarchy_excluded_caller(source_role) {
                answer.open_reasons.push(reason);
                return Ok(());
            }
            self.go_embedding_subtypes_walk(context_id, source_role, target, &walk, &mut answer)?;
            walk.check()?;
            let typed = self.ready.typed_source();
            let connection = self.ready.inventory.connection();
            match typed.go_member_declarations(&[target], cancellation)? {
                Some(declarations) => {
                    if declarations.iter().any(|declaration| {
                        matches!(
                            declaration.kind,
                            crate::analyzer::resolution::GoMemberDeclarationKind::Interface { .. }
                        )
                    }) {
                        match self.go_interface_method_inventory(
                            context_id,
                            source_role,
                            target,
                            &walk,
                        )? {
                            Some(methods) if !methods.complete => answer
                                .open_reasons
                                .push("interface method set is incomplete"),
                            // Every type satisfies an empty interface, but `interface{}`
                            // is not a hierarchy ancestor (#7509): it is supported and
                            // never expanded. Only its embedding subtypes are edges.
                            Some(methods) if methods.methods.is_empty() => {}
                            Some(methods) => {
                                let mut names = methods
                                    .methods
                                    .iter()
                                    .map(|method| method.callable_lookup)
                                    .collect::<Vec<_>>();
                                names.sort_unstable();
                                names.dedup();
                                let Some(keys) = typed.go_lookup_read_keys(
                                    &names,
                                    TypedFactRelation::InterfaceMethodLookup,
                                    cancellation,
                                )?
                                else {
                                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                                };
                                answer.read_keys.names.extend(keys.iter().copied());
                                let (rarest, stopped) = go_rarest_method_lookup(
                                    connection,
                                    context_id,
                                    &keys,
                                    cancellation,
                                    session,
                                )?;
                                if stopped {
                                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                                }
                                if let Some(lookup) = rarest {
                                    let Some(definition) = methods
                                        .methods
                                        .iter()
                                        .find(|method| method.callable_lookup == lookup)
                                        .and_then(|method| method.definition)
                                    else {
                                        answer
                                            .open_reasons
                                            .push("interface method has no selected Go name");
                                        return Ok(());
                                    };
                                    let Some((name, _)) = self.go_hierarchy_method_identity(
                                        context_id,
                                        source_role,
                                        definition,
                                    )?
                                    else {
                                        answer
                                            .open_reasons
                                            .push("interface method has no selected Go name");
                                        return Ok(());
                                    };
                                    let mut discovery = GoDirectSubtypeAnswer {
                                        edges: Vec::new(),
                                        ambiguous: Vec::new(),
                                        open: Vec::new(),
                                        open_reasons: Vec::new(),
                                        read_keys: GoHierarchyReadKeys::default(),
                                    };
                                    let discovered = self.go_discovered_receivers_for_lookup_walk(
                                        context_id,
                                        source_role,
                                        lookup,
                                        &name,
                                        &walk,
                                        &mut discovery,
                                    );
                                    #[cfg(any(test, feature = "test-support"))]
                                    if let Ok(candidates) = &discovered {
                                        walk_stop_probe::stop(
                                            walk_stop_probe::Point::Discovery,
                                            session,
                                            candidates.len(),
                                            discovery.open_reasons.is_empty(),
                                        );
                                    }
                                    let candidate_owners = match discovered {
                                        Ok(candidates) => candidates,
                                        Err(exit) => {
                                            answer.ambiguous.extend(discovery.ambiguous);
                                            answer.open.extend(discovery.open);
                                            answer.open_reasons.extend(discovery.open_reasons);
                                            answer
                                                .read_keys
                                                .names
                                                .extend(discovery.read_keys.names);
                                            return Err(exit);
                                        }
                                    };
                                    if let Err(exit) = walk.check() {
                                        answer.open.extend(
                                            candidate_owners
                                                .iter()
                                                .map(|receiver| receiver.identity()),
                                        );
                                        return Err(exit);
                                    }
                                    // A pointer-only method makes its receiver type a
                                    // subtype, and also reaches structs that embed the
                                    // type. Seed type identities and prove both forms.
                                    let mut owners = candidate_owners
                                        .iter()
                                        .map(|receiver| receiver.identity())
                                        .collect::<Vec<_>>();
                                    owners.sort_unstable();
                                    owners.dedup();
                                    let mut closure = GoDirectSubtypeAnswer {
                                        edges: Vec::new(),
                                        ambiguous: Vec::new(),
                                        open: Vec::new(),
                                        open_reasons: Vec::new(),
                                        read_keys: GoHierarchyReadKeys::default(),
                                    };
                                    #[cfg(any(test, feature = "test-support"))]
                                    walk_stop_probe::closure();
                                    let closed = self.go_close_satisfying_embeddings_walk(
                                        context_id,
                                        source_role,
                                        target,
                                        &[target],
                                        &owners,
                                        &[0, 1],
                                        &walk,
                                        &mut closure,
                                        // One satisfying form proves the edge.
                                        |_, _| Ok(std::ops::ControlFlow::Break(())),
                                    );
                                    // Discovery is enumeration, never positive
                                    // subtype evidence. Only the strict closure
                                    // contributes definite edges.
                                    answer.edges.extend(closure.edges);
                                    answer.ambiguous.extend(discovery.ambiguous);
                                    answer.ambiguous.extend(closure.ambiguous);
                                    answer.open.extend(discovery.open);
                                    answer.open.extend(closure.open);
                                    answer.open_reasons.extend(discovery.open_reasons);
                                    answer.open_reasons.extend(closure.open_reasons);
                                    answer.read_keys.names.extend(discovery.read_keys.names);
                                    answer.read_keys.names.extend(closure.read_keys.names);
                                    closed?;
                                }
                            }
                            None => answer
                                .open_reasons
                                .push("interface method set is unavailable"),
                        }
                    }
                }
                None => return Err(GoHierarchyExit::Stopped(walk.stop_cause())),
            }
            Ok(())
        })();
        // Direct subtypes are strict, even when an embedding points back to its target.
        answer.edges.retain(|candidate| *candidate != target);
        answer.ambiguous.retain(|candidate| *candidate != target);
        answer.open.retain(|candidate| *candidate != target);
        answer.edges.sort_unstable();
        answer.edges.dedup();
        answer.ambiguous.sort_unstable();
        answer.ambiguous.dedup();
        answer.open.sort_unstable();
        answer.open.dedup();
        #[cfg(test)]
        super::go_world::cancel_at("hierarchy");
        match outcome.and_then(|()| walk.check()) {
            Ok(()) => {}
            Err(GoHierarchyExit::Store(error)) => return Err(error),
            Err(GoHierarchyExit::Stopped(cause)) => {
                answer.open_reasons.push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                answer.open_reasons.push(match cause {
                    GoHierarchyStopCause::Cancelled => "hierarchy request cancelled",
                    GoHierarchyStopCause::BudgetExceeded => "hierarchy budget exceeded",
                    GoHierarchyStopCause::SessionUnavailable => "hierarchy session unavailable",
                });
            }
        }
        Ok(answer)
    }

    fn go_checked_hierarchy_reference(
        forward: &mut crate::analyzer::resolution::FactResolutionOperation<'_>,
        reference: SemanticId,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<crate::analyzer::resolution::FactResolutionAnswer> {
        walk.step()?;
        let answer = forward
            .resolve_reference_with_metrics(reference, &mut ResolutionBatchMetrics::default())?;
        #[cfg(any(test, feature = "test-support"))]
        walk_stop_probe::after_reference_resolution(walk.session);
        walk.check()?;
        Ok(answer)
    }

    /// Resolve a selected Go type reference using the same forward operation
    /// that confirms direct embeddings.
    fn go_hierarchy_reference_binding(
        &self,
        context_id: i64,
        source_role: &str,
        reference: SemanticId,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<GoHierarchyReferenceBinding> {
        let cancellation = walk.cancellation;
        let Some(ordinal) = reference.ordinal() else {
            return Ok(Err("alias target forward context is unavailable"));
        };
        let mount = self
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        let lexical = self.ready.lexical_source();
        let value = match self.with_go_hierarchy_forward_at_path(
            context_id,
            source_role,
            SelectedResolutionMountOrdinal::new(ordinal),
            mount.persisted_relative_path(),
            walk,
            |forward| {
                let result = Self::go_checked_hierarchy_reference(forward, reference, walk)?;
                let binding = result.binding();
                if binding.completion() != &ResolutionCompletion::Complete
                    || binding.targets().is_empty()
                {
                    return Ok(Err("alias target is unresolved"));
                }
                let [target] = binding.targets() else {
                    return Ok(Err("alias target binding is ambiguous"));
                };
                let support = self.go_type_supports_effective(
                    context_id,
                    source_role,
                    *target,
                    cancellation,
                )?;
                walk.check()?;
                let universe = if support == GoTypeSupport::Unsupported {
                    crate::analyzer::resolution::universe_entry_for_identity(
                        &lexical,
                        *target,
                        cancellation,
                    )?
                } else {
                    None
                };
                walk.check()?;
                Ok(Ok((*target, universe)))
            },
        )? {
            Ok(value) => value,
            Err(GoHierarchyForwardUnavailable::ImportContext)
            | Err(GoHierarchyForwardUnavailable::ForwardAdmission) => {
                return Ok(Err("alias target forward context is unavailable"));
            }
        };
        walk.check()?;
        Ok(value)
    }

    fn go_opaque_alias_is_complete_function(
        &self,
        target: SemanticId,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<bool> {
        let typed = self.ready.typed_source();
        let mut signatures = 0;
        let mut callback =
            |_page: &[crate::analyzer::resolution::fact_source::SelectedTypedRow<
                crate::analyzer::resolution::typed_facts::LoweredCallableSignatureProperty,
            >]| {
                signatures += _page.len();
                Ok(true)
            };
        let outcome = typed.visit_callable_signature_pages_for_definitions(
            crate::analyzer::resolution::fact_source::TypedFactRequest::new(&[target]),
            walk.cancellation,
            &mut TypedFactPageVisitor::new(&mut callback),
        )?;
        if !outcome.is_exhausted() {
            walk.check()?;
            return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
        }
        walk.check()?;
        Ok(signatures == 1 && outcome.evidence() == &ResolutionCompletion::Complete)
    }

    /// Follow a selected reference through aliases to a selected declaration
    /// or an exactly typed primitive terminal.
    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_alias_chain_terminal(
        &self,
        context_id: i64,
        source_role: &str,
        mut reference: SemanticId,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<std::result::Result<GoAliasTerminal, &'static str>> {
        walk.check()?;
        if let Some(cached) = walk.alias_terminals.borrow().get(&reference).cloned() {
            return Ok(cached);
        }
        let initial_reference = reference;
        let result =
            (|| -> GoHierarchyWalkResult<std::result::Result<GoAliasTerminal, &'static str>> {
                let cancellation = walk.cancellation;
                let mut visited = std::collections::HashSet::new();
                let mut pointer = false;
                let mut generic = false;
                for _ in 0..32 {
                    walk.step()?;
                    let binding = if let Some(binding) =
                        walk.alias_ref_bindings.borrow().get(&reference).copied()
                    {
                        binding
                    } else {
                        let binding = self.go_hierarchy_reference_binding(
                            context_id,
                            source_role,
                            reference,
                            walk,
                        )?;
                        walk.check()?;
                        walk.alias_ref_bindings
                            .borrow_mut()
                            .insert(reference, binding);
                        binding
                    };
                    let (target, universe) = match binding {
                        Ok(binding) => binding,
                        Err(reason) => return Ok(Err(reason)),
                    };
                    if !visited.insert(target) {
                        return Ok(Err("alias target cycle"));
                    }
                    let support = self.go_type_supports_effective(
                        context_id,
                        source_role,
                        target,
                        cancellation,
                    )?;
                    walk.check()?;
                    match support {
                        GoTypeSupport::Supported => {
                            return Ok(Ok(GoAliasTerminal::Selected(target, pointer, generic)));
                        }
                        GoTypeSupport::Unsupported => {
                            if let Some(universe) = universe {
                                return Ok(Ok(GoAliasTerminal::Universe(universe)));
                            }
                            return Ok(Err("alias target is outside the mounted workspace"));
                        }
                        GoTypeSupport::Open => {}
                    }
                    let step = if let Some(step) =
                        walk.alias_decl_steps.borrow().get(&target).cloned()
                    {
                        step
                    } else {
                        let step = (|| -> GoHierarchyWalkResult<std::result::Result<GoAliasDeclStep, &'static str>> {
                            let (Some(mount), Some(key)) = (target.ordinal(), target.local_key()) else {
                                return Ok(Err("alias target has no selected declaration"));
                            };
                            let role = match self.go_file_statement_role(
                                context_id,
                                source_role,
                                mount,
                                walk.cancellation,
                            ) {
                                Ok(Some(role)) => role,
                                Ok(None) => {
                                    return Ok(Err(
                                        "alias target has no selected declaration identity",
                                    ));
                                }
                                Err(super::go_world::GoReadError::Cancelled) => {
                                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                                }
                                Err(super::go_world::GoReadError::Store(error)) => {
                                    return Err(GoHierarchyExit::Store(error));
                                }
                            };
                            let connection = self.ready.inventory.connection();
                            let alias: Option<(i64, Option<i64>)> = connection
                                .prepare_cached(GO_ALIAS_TARGET_TYPE_SQL.as_str())?
                                .query_row(params![mount, key, context_id, role], |row| {
                                    Ok((row.get(0)?, row.get(1)?))
                                })
                                .optional()?;
                            walk.check()?;
                            let Some((blob_id, Some(type_id))) = alias else {
                                return Ok(Err("alias target has no selected declaration identity"));
                            };
                            use crate::analyzer::store::selected_read::queries::go::{
                                GoAliasTargetShape, GoUnderlyingReferenceKey,
                            };
                            let (pointer_hops, generic_hops, terminal_kind, truncated, invalid) = match self
                                .ready
                                .go_selection::<GoAliasTargetShape>(
                                    &GoUnderlyingReferenceKey { mount, type_id },
                                    walk.cancellation,
                                ) {
                                Ok(shape) => shape,
                                Err(super::go_world::GoReadError::Cancelled) => {
                                    return Err(GoHierarchyExit::Stopped(GoHierarchyStopCause::Cancelled));
                                }
                                Err(super::go_world::GoReadError::Store(error)) => {
                                    return Err(GoHierarchyExit::Store(error));
                                }
                            };
                            if truncated {
                                return Ok(Err("alias target head exceeded its depth limit"));
                            }
                            if invalid || terminal_kind.is_none() {
                                return Ok(Err("alias target shape is invalid or unsupported"));
                            }
                            if terminal_kind == Some(14)
                                && generic_hops == 0
                                && self.go_opaque_alias_is_complete_function(target, walk)?
                            {
                                return Ok(Ok(GoAliasDeclStep::StructuralNonMatch));
                            }
                            match terminal_kind {
                                Some(0) => {}
                                Some(2..=6 | 12 | 13) => {
                                    return Ok(Ok(GoAliasDeclStep::StructuralNonMatch));
                                }
                                Some(14) => {
                                    return Ok(Err("alias target has opaque or unsupported shape"));
                                }
                                Some(_) | None => {
                                    return Ok(Err("alias target has unsupported shape"));
                                }
                            }
                            #[cfg(any(test, feature = "test-support"))]
                            embedding_discovery_probe::alias_decl_step_read();
                            walk.check()?;
                            let mut statement =
                                connection.prepare_cached(GO_EMBEDDED_REFERENCE_SQL.as_str())?;
                            let sites = statement
                                .query_map(params![blob_id, type_id], |row| row.get::<_, u32>(0))?
                                .collect::<rusqlite::Result<Vec<_>>>()?;
                            #[cfg(any(test, feature = "test-support"))]
                            embedding_discovery_probe::alias_decl_step_sql_read();
                            walk.check()?;
                            let [site] = sites.as_slice() else {
                                return Ok(Err("alias target has no unique selected native reference"));
                            };
                            Ok(Ok(GoAliasDeclStep::Reference {
                                reference: SemanticId::local(mount, *site),
                                pointer: pointer_hops > 0,
                                generic: generic_hops > 0,
                            }))
                        })()?;
                        walk.check()?;
                        walk.alias_decl_steps
                            .borrow_mut()
                            .insert(target, step.clone());
                        step
                    };
                    match step {
                        Ok(GoAliasDeclStep::Reference {
                            reference: next,
                            pointer: p,
                            generic: g,
                        }) => {
                            pointer |= p;
                            generic |= g;
                            reference = next;
                        }
                        Ok(GoAliasDeclStep::StructuralNonMatch) => {
                            return Ok(Ok(GoAliasTerminal::StructuralNonMatch));
                        }
                        Err(reason) => return Ok(Err(reason)),
                    }
                }
                Ok(Err("alias chain exceeded its bound"))
            })();
        if let Ok(result) = &result {
            walk.alias_terminals
                .borrow_mut()
                .insert(initial_reference, result.clone());
        }
        result
    }

    /// Scan once for a walk/context/role; callers retain this value and the
    /// read receipt captured around the call for other roots in that walk.
    pub fn go_forward_empty_interface_scan(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoForwardEmptyInterfaceScan> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        self.go_forward_empty_interface_scan_effective(context_id, source_role, &effective, session)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_forward_empty_interface_scan_effective(
        &self,
        context_id: i64,
        source_role: &str,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoForwardEmptyInterfaceScan> {
        let mut scan = GoForwardEmptyInterfaceScan {
            context_id,
            source_role: source_role.to_owned(),
            open_reasons: Vec::new(),
            complete: true,
        };
        let walk = GoHierarchyWalk::new(cancellation, session);
        let mut phase = "forward empty interface scan was stopped";
        let outcome = (|| -> GoHierarchyWalkResult<()> {
            walk.check()?;
            if let Some(reason) = go_hierarchy_excluded_caller(source_role) {
                scan.complete = false;
                scan.open_reasons.push(reason);
                return Ok(());
            }
            if let Some(reason) =
                self.go_forward_package_census_effective(context_id, source_role, None, &walk)?
            {
                scan.open_reasons.push(reason);
                scan.complete = false;
            }
            walk.check()?;
            let connection = self.ready.inventory.connection();
            let mut statement = connection.prepare_cached(GO_SELECTED_INTERFACES_SQL.as_str())?;
            let mut rows = statement.query(params![context_id, source_role])?;
            let mut declared = Vec::new();
            while let Some(row) = rows.next()? {
                walk.step()?;
                declared.push((
                    SemanticId::local(row.get::<_, u32>(0)?, row.get::<_, u32>(1)?),
                    row.get::<_, Option<i64>>(2)?,
                    row.get::<_, bool>(3)?,
                ));
            }
            drop(rows);
            drop(statement);
            for (interface, has_named_children, has_own_method) in declared {
                walk.check()?;
                // An interface with a declared method is nominated by that
                // method. An empty interface is no hierarchy ancestor (#7509), so
                // only a methodless body with embedded or unknown members needs its
                // inventory closed: the producer's exact kind-13 syntax flag proves
                // an otherwise methodless body empty; absent or malformed type
                // evidence still needs inventory.
                if has_own_method || has_named_children == Some(0) {
                    continue;
                }
                match self.go_interface_method_inventory(
                    context_id,
                    source_role,
                    interface,
                    &walk,
                )? {
                    Some(inventory) if !inventory.complete => {
                        scan.open_reasons
                            .push("forward interface inventory is incomplete");
                        scan.complete = false;
                    }
                    None => {
                        scan.open_reasons
                            .push("forward interface inventory is unavailable");
                        scan.complete = false;
                    }
                    _ => {}
                }
            }
            walk.check()?;
            phase = "forward inline interface alias scan was stopped";
            let mut aliases = connection.prepare_cached(GO_SELECTED_ALIASES_SQL.as_str())?;
            let mut alias_rows = aliases.query(params![context_id, source_role])?;
            let mut selected_aliases = Vec::new();
            while let Some(row) = alias_rows.next()? {
                walk.step()?;
                selected_aliases.push((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, u32>(2)?,
                ));
            }
            drop(alias_rows);
            drop(aliases);
            for (blob_id, target_type_id, mount) in selected_aliases {
                walk.check()?;
                let Some(target_type_id) = target_type_id else {
                    scan.open_reasons
                        .push("forward inline interface alias target is unavailable");
                    scan.complete = false;
                    continue;
                };
                let (inline_interface, named, capped, unsupported): (bool, bool, bool, bool) =
                    connection
                        .prepare_cached(GO_ALIAS_INTERFACE_HEAD_SQL.as_str())?
                        .query_row(params![blob_id, target_type_id], |row| {
                            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                        })?;
                walk.step()?;
                if inline_interface {
                    scan.open_reasons
                        .push("forward inline interface alias inventory is unavailable");
                    scan.complete = false;
                }
                if capped {
                    scan.open_reasons
                        .push("forward inline interface alias head exceeded bounded traversal");
                    scan.complete = false;
                }
                if unsupported {
                    scan.open_reasons
                        .push("forward inline interface alias head is unsupported or missing");
                    scan.complete = false;
                }
                if named && !inline_interface && !capped && !unsupported {
                    let mut sites =
                        connection.prepare_cached(GO_EMBEDDED_REFERENCE_SQL.as_str())?;
                    let references = sites
                        .query_map(params![blob_id, target_type_id], |row| row.get::<_, u32>(0))?
                        .collect::<rusqlite::Result<Vec<_>>>()?;
                    let terminal = match references.as_slice() {
                        [site] => self.go_alias_chain_terminal(
                            context_id,
                            source_role,
                            SemanticId::local(mount, *site),
                            &walk,
                        )?,
                        _ => Err("alias target has no unique selected native reference"),
                    };
                    if terminal.is_err() {
                        scan.open_reasons
                            .push("alias target has no complete selected terminal");
                        scan.complete = false;
                    }
                    walk.check()?;
                }
            }
            #[cfg(test)]
            super::go_world::CANCEL_AFTER_ALIAS_SCAN.with(|slot| {
                if let Some(token) = slot.borrow_mut().take() {
                    token.cancel();
                }
            });
            walk.check()?;
            Ok(())
        })();
        match outcome {
            Ok(()) => {}
            Err(GoHierarchyExit::Store(error)) => return Err(error),
            Err(GoHierarchyExit::Stopped(cause)) => {
                scan.open_reasons.push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                scan.open_reasons.push(phase);
                scan.open_reasons.push(match cause {
                    GoHierarchyStopCause::Cancelled => "hierarchy request cancelled",
                    GoHierarchyStopCause::BudgetExceeded => "hierarchy budget exceeded",
                    GoHierarchyStopCause::SessionUnavailable => "hierarchy session unavailable",
                });
                scan.complete = false;
            }
        }
        Ok(scan)
    }

    /// Prove that every expected peer in the selected package universe has a
    /// unique mounted, ready, recovery-free Go publication. A caller may pass
    /// one exact package or ask for the whole selected context universe.
    /// `None` means certified; `Some` is explicit incomplete evidence.
    pub fn go_forward_package_census(
        &self,
        context_id: i64,
        source_role: &str,
        package_id: Option<i64>,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<Option<&'static str>> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        let walk = GoHierarchyWalk::new(&effective, session);
        match self.go_forward_package_census_effective(context_id, source_role, package_id, &walk) {
            Ok(answer) => Ok(answer),
            Err(GoHierarchyExit::Stopped(_)) => Ok(Some("forward census was stopped")),
            Err(GoHierarchyExit::Store(error)) => Err(error),
        }
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_forward_package_census_effective(
        &self,
        context_id: i64,
        source_role: &str,
        package_id: Option<i64>,
        walk: &GoHierarchyWalk<'_>,
    ) -> GoHierarchyWalkResult<Option<&'static str>> {
        walk.step()?;
        if let Some(reason) = go_hierarchy_excluded_caller(source_role) {
            return Ok(Some(reason));
        }
        if self.go_walk_selection_coverage(context_id, source_role, walk)?
            != super::go_context::GoHierarchySelectionCoverage::Workspace
        {
            return Ok(Some("forward census scope is incomplete"));
        }
        let connection = self.ready.inventory.connection();
        walk.step()?;
        let unplaced: bool = connection
            .prepare_cached(&format!(
                "SELECT EXISTS(SELECT 1 FROM ({}) LIMIT 1)",
                super::go_context::UNPLACED_TRANSIENT_SOURCES
            ))?
            .query_row([], |row| row.get(0))?;
        walk.step()?;
        if unplaced {
            return Ok(Some("forward census has unplaced transient source"));
        }
        let mut statement = connection.prepare_cached(GO_FORWARD_CENSUS_SQL.as_str())?;
        let mut rows = statement.query(params![context_id, source_role, package_id])?;
        let mut seen = std::collections::HashSet::new();
        let mut any = false;
        while let Some(row) = rows.next()? {
            walk.step()?;
            any = true;
            let package: i64 = row.get(0)?;
            let accepted: bool = row.get(1)?;
            let version: Option<i64> = row.get(2)?;
            let ordinal: Option<u32> = row.get(3)?;
            let blob_id: Option<i64> = row.get(4)?;
            let oid: Option<String> = row.get(5)?;
            let generation: Option<i64> = row.get(6)?;
            let scoped: Option<u32> = row.get(7)?;
            let Some(version) = version else {
                return Ok(Some("forward census package has no selected source"));
            };
            if !accepted
                || !seen.insert((package, version))
                || ordinal.is_none()
                || scoped != ordinal
            {
                return Ok(Some("forward census placement is incomplete or ambiguous"));
            }
            let (Some(blob_id), Some(oid), Some(generation)) = (blob_id, oid, generation) else {
                return Ok(Some("forward census selected content is unavailable"));
            };
            let admitted: Option<i64> = connection
                .prepare_cached(brokk_bifrost_core::analyzer::go_facts::GO_SOURCE_HEADER_SQL)?
                .query_row(
                    params![
                        oid,
                        generation,
                        brokk_bifrost_core::analyzer::go_facts::GO_SOURCE_FACTS_VERSION,
                        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                            crate::analyzer::Language::Go
                        )
                        .facts_version,
                        brokk_bifrost_store_api::structural_vocabulary::structural_format_identity(
                            crate::analyzer::Language::Go
                        )
                        .witness
                        .as_ref()
                        .map(|w| w.as_slice())
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            walk.step()?;
            if admitted != Some(blob_id) {
                return Ok(Some("forward census Go source is not ready"));
            }
            let recovered: bool = connection.prepare_cached("SELECT EXISTS(SELECT 1 FROM main.source_structural_recovered_regions WHERE blob_id=?1)")?.query_row(
                [blob_id], |row| row.get(0),
            )?;
            walk.step()?;
            if recovered {
                return Ok(Some("forward census source has recovered regions"));
            }
        }
        if !any {
            return Ok(Some("forward census has no selected source"));
        }
        walk.check()?;
        Ok(None)
    }

    /// Resolve embedded and structural parents of a type.
    /// An interface is a structural parent when the type (form 0) or a pointer
    /// to it (form 1) satisfies it. Method families use the same rule.
    /// A source row without a native reference remains explicit open evidence.
    pub fn go_direct_supertypes(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSupertypeAnswer> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        let cancellation = &effective;
        let scan = self.go_forward_empty_interface_scan_effective(
            context_id,
            source_role,
            cancellation,
            session,
        )?;
        self.go_direct_supertypes_with_scan_effective(
            context_id,
            source_role,
            definition,
            &scan,
            cancellation,
            session,
        )
    }

    /// The selected scan belongs to this walk, context, and role. The caller
    /// replays its receipt and polls the same session before reusing it.
    pub fn go_direct_supertypes_with_scan(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        scan: &GoForwardEmptyInterfaceScan,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSupertypeAnswer> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        self.go_direct_supertypes_with_scan_effective(
            context_id,
            source_role,
            definition,
            scan,
            &effective,
            session,
        )
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_direct_supertypes_with_scan_effective(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        scan: &GoForwardEmptyInterfaceScan,
        cancellation: &CancellationToken,
        session: &ResolutionSession,
    ) -> Result<GoDirectSupertypeAnswer> {
        assert_eq!(scan.context_id, context_id);
        assert_eq!(scan.source_role, source_role);
        let walk = GoHierarchyWalk::new(cancellation, session);
        let mut answer = GoDirectSupertypeAnswer {
            parents: Vec::new(),
            open_reasons: Vec::new(),
            forward_satisfaction_enumerated: false,
            forward_open_reasons: Vec::new(),
        };
        let mut forward_open_reasons = Vec::new();
        let mut forward_phase = "forward satisfaction was stopped";
        let mut embeddings_completed = false;
        let outcome = (|| -> GoHierarchyWalkResult<()> {
            if go_hierarchy_reasons_have_terminal_stop(&scan.open_reasons) {
                let cause = if scan.open_reasons.contains(&"hierarchy budget exceeded") {
                    GoHierarchyStopCause::BudgetExceeded
                } else if scan.open_reasons.contains(&"hierarchy session unavailable") {
                    GoHierarchyStopCause::SessionUnavailable
                } else {
                    GoHierarchyStopCause::Cancelled
                };
                return Err(GoHierarchyExit::Stopped(cause));
            }
            walk.check()?;
            if let Some(reason) = go_hierarchy_excluded_caller(source_role) {
                answer.open_reasons.push(reason);
                forward_open_reasons.push(reason);
                return Ok(());
            }
            self.go_direct_embeddings_walk(
                context_id,
                source_role,
                definition,
                &walk,
                &mut answer,
            )?;
            embeddings_completed = true;
            #[cfg(any(test, feature = "test-support"))]
            if answer.embeddings_complete() {
                forward_proof_stop_probe::fire_after_complete_embeddings(session);
            }
            walk.check()?;
            let support =
                self.go_type_supports_effective(context_id, source_role, definition, cancellation)?;
            walk.check()?;
            if support != GoTypeSupport::Supported {
                answer
                    .forward_open_reasons
                    .push("forward root has no selected declaration identity");
                return Ok(());
            }
            let typed = self.ready.typed_source();
            let Some(root_declarations) =
                typed.go_member_declarations(&[definition], cancellation)?
            else {
                walk.check()?;
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            };
            let Some(root_kind) = root_declarations
                .into_iter()
                .find(|declaration| declaration.definition == definition)
                .map(|declaration| declaration.kind)
            else {
                answer
                    .forward_open_reasons
                    .push("forward root kind is unavailable");
                return Ok(());
            };
            let connection = self.ready.inventory.connection();
            forward_open_reasons.extend(scan.open_reasons.iter().copied());
            let mut names = Vec::new();
            let mut owners = std::collections::VecDeque::from([definition]);
            let mut visited = std::collections::HashSet::new();
            let mut complete = answer.embeddings_complete() && scan.complete;
            while let Some(owner) = owners.pop_front() {
                if !visited.insert(owner) {
                    continue;
                }
                walk.step()?;
                let Some(declarations) = typed.go_member_declarations(&[owner], cancellation)?
                else {
                    walk.check()?;
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                };
                let Some(kind) = declarations
                    .into_iter()
                    .find(|d| d.definition == owner)
                    .map(|d| d.kind)
                else {
                    forward_open_reasons.push("forward owner kind is unavailable");
                    complete = false;
                    continue;
                };
                if matches!(
                    kind,
                    crate::analyzer::resolution::GoMemberDeclarationKind::Interface { .. }
                ) {
                    match self.go_interface_method_inventory(
                        context_id,
                        source_role,
                        owner,
                        &walk,
                    )? {
                        Some(inventory) => {
                            if !inventory.complete {
                                forward_open_reasons
                                    .push("forward interface method inventory is incomplete");
                                complete = false;
                            }
                            names.extend(
                                inventory
                                    .methods
                                    .into_iter()
                                    .map(|method| method.callable_lookup),
                            );
                        }
                        None => {
                            forward_open_reasons
                                .push("forward interface method inventory is unavailable");
                            complete = false;
                        }
                    }
                } else {
                    let (Some(ordinal), Some(key)) = (owner.ordinal(), owner.local_key()) else {
                        forward_open_reasons.push("forward owner has no local identity");
                        complete = false;
                        continue;
                    };
                    let mut statement =
                        connection.prepare_cached(GO_OWNER_METHOD_NAMES_SQL.as_str())?;
                    let mut rows =
                        statement.query(params![ordinal, key, context_id, source_role])?;
                    while let Some(row) = rows.next()? {
                        walk.step()?;
                        let name: String = row.get(0)?;
                        names.push(self.go_static_member_lookup(&name));
                    }
                }
                walk.check()?;
                let embedded = if owner == definition {
                    None
                } else {
                    let mut embedded = GoDirectSupertypeAnswer {
                        parents: Vec::new(),
                        open_reasons: Vec::new(),
                        forward_satisfaction_enumerated: false,
                        forward_open_reasons: Vec::new(),
                    };
                    self.go_direct_embeddings_walk(
                        context_id,
                        source_role,
                        owner,
                        &walk,
                        &mut embedded,
                    )?;
                    Some(embedded)
                };
                walk.check()?;
                let parents = embedded
                    .as_ref()
                    .map_or(answer.parents.as_slice(), |a| a.parents.as_slice());
                if embedded.as_ref().is_some_and(|a| !a.embeddings_complete()) {
                    forward_open_reasons.push("forward embedding closure is incomplete");
                    complete = false;
                }
                for parent in parents {
                    if parent.open_reason.is_some()
                        || parent.completion != ResolutionCompletion::Complete
                        || parent.targets.len() != 1
                    {
                        forward_open_reasons.push("forward embedded owner is unresolved");
                        complete = false;
                    }
                    owners.extend(parent.targets.iter().copied());
                }
            }
            walk.check()?;
            names.sort_unstable();
            names.dedup();
            let mut candidates = std::collections::HashSet::new();
            if !names.is_empty() {
                let Some(keys) = typed.go_lookup_read_keys(
                    &names,
                    TypedFactRelation::InterfaceMethodLookup,
                    cancellation,
                )?
                else {
                    return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                };
                let mut names_by_identity = std::collections::HashMap::new();
                for key in &keys {
                    if let Some(identity_id) = key.identity_id {
                        #[cfg(any(test, feature = "test-support"))]
                        walk_stop_probe::stop(walk_stop_probe::Point::Spelling, session, 0, false);
                        walk.step()?;
                        let spelling: String = connection
                            .prepare_cached(
                                "SELECT spelling FROM main.resolution_identities WHERE id=?1",
                            )?
                            .query_row([identity_id], |row| row.get(0))?;
                        names_by_identity.insert(identity_id, spelling);
                    }
                }
                let mut nominations = Vec::new();
                let mut stopped = false;
                let mut callback =
                    |page: &[crate::analyzer::store::resolution_typed::GoLookupCandidate]| {
                        for candidate in page {
                            if walk.step().is_err() {
                                stopped = true;
                                return Ok(false);
                            }
                            nominations.push(*candidate);
                            #[cfg(any(test, feature = "test-support"))]
                            walk_stop_probe::stop(
                                walk_stop_probe::Point::Buffered,
                                session,
                                nominations.len(),
                                false,
                            );
                        }
                        Ok(true)
                    };
                #[cfg(any(test, feature = "test-support"))]
                walk_stop_probe::page();
                let outcome = typed.visit_go_interface_method_candidate_pages(
                    &names,
                    cancellation,
                    &mut TypedFactPageVisitor::new(&mut callback),
                )?;
                walk.finish_visit(stopped, &outcome)?;
                for nomination in nominations {
                    #[cfg(any(test, feature = "test-support"))]
                    walk_stop_probe::nomination();
                    walk.step()?;
                    let Some(name) = names_by_identity.get(&nomination.identity_id) else {
                        forward_open_reasons.push("forward nomination name is unavailable");
                        complete = false;
                        continue;
                    };
                    let Some(role) = (match self.go_source_role_for_mount_read(
                        context_id,
                        nomination.mount,
                        cancellation,
                    ) {
                        Ok(role) => role,
                        Err(super::go_world::GoReadError::Cancelled) => {
                            return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                        }
                        Err(super::go_world::GoReadError::Store(error)) => {
                            return Err(GoHierarchyExit::Store(error));
                        }
                    }) else {
                        forward_open_reasons.push("forward nomination role is unavailable");
                        complete = false;
                        continue;
                    };
                    if role != "go" && role != source_role {
                        continue;
                    }
                    let mut statement =
                        connection.prepare_cached(GO_METHOD_INTERFACE_OWNERS_SQL.as_str())?;
                    let mut rows = statement.query(params![
                        nomination.mount.get(),
                        nomination.blob_id,
                        name,
                        context_id,
                        source_role
                    ])?;
                    while let Some(row) = rows.next()? {
                        walk.step()?;
                        candidates.insert(SemanticId::local(
                            nomination.mount.get(),
                            row.get::<_, u32>(0)?,
                        ));
                    }
                }
            }
            // The inverse embedding relation expands interface targets whose own
            // method rows are absent because they inherit all their methods.
            forward_phase = "forward interface target closure was stopped";
            let mut ordered_candidates = candidates.iter().copied().collect::<Vec<_>>();
            ordered_candidates.sort_unstable();
            let mut queue = std::collections::VecDeque::from(ordered_candidates);
            let mut expanded = std::collections::HashSet::new();
            while let Some(interface) = queue.pop_front() {
                if !expanded.insert(interface) {
                    continue;
                }
                walk.step()?;
                let mut descendants = GoDirectSubtypeAnswer {
                    edges: Vec::new(),
                    ambiguous: Vec::new(),
                    open: Vec::new(),
                    open_reasons: Vec::new(),
                    read_keys: GoHierarchyReadKeys::default(),
                };
                self.go_embedding_subtypes_walk(
                    context_id,
                    source_role,
                    interface,
                    &walk,
                    &mut descendants,
                )?;
                if !descendants.is_complete() || !descendants.ambiguous.is_empty() {
                    forward_open_reasons.push("forward interface target closure is incomplete");
                    complete = false;
                }
                for child in descendants
                    .edges
                    .into_iter()
                    .chain(descendants.ambiguous)
                    .chain(descendants.open)
                {
                    walk.step()?;
                    match typed.go_member_declarations(&[child], cancellation)? {
                        Some(declarations) if declarations.iter().any(|d| d.definition == child && matches!(d.kind, crate::analyzer::resolution::GoMemberDeclarationKind::Interface { .. })) => {
                            candidates.insert(child);
                            queue.push_back(child);
                        }
                        Some(declarations) if declarations.iter().any(|d| d.definition == child) => {}
                        Some(_) => {
                            forward_open_reasons.push("forward target kind is unavailable");
                            complete = false;
                        }
                        None => {
                            walk.check()?;
                            return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
                        }
                    }
                }
            }
            forward_phase = "forward satisfaction was stopped";
            let forms = go_candidate_receiver_forms(Some(&root_kind), &[0, 1]);
            let mut candidates = candidates.into_iter().collect::<Vec<_>>();
            candidates.sort_unstable();
            for interface in candidates {
                walk.check()?;
                if interface == definition {
                    continue;
                }
                // Nomination rows are only candidates. The selected interface
                // method inventory, including inherited methods, owns the proof
                // that this target's contract was fully enumerated.
                match self.go_interface_method_inventory(
                    context_id,
                    source_role,
                    interface,
                    &walk,
                )? {
                    Some(inventory) if inventory.complete => {}
                    Some(_) => {
                        forward_open_reasons
                            .push("forward candidate interface inventory is incomplete");
                        complete = false;
                    }
                    None => {
                        forward_open_reasons
                            .push("forward candidate interface inventory is unavailable");
                        complete = false;
                    }
                }
                // One satisfying form settles the pair, whatever the other gives.
                let mut satisfied = false;
                let mut unsettled = Vec::new();
                for &form in &forms {
                    walk.check()?;
                    let receiver =
                        crate::analyzer::resolution::ResolutionTypeRef::new(definition, form);
                    let satisfaction = self.go_selected_type_satisfaction(
                        context_id,
                        source_role,
                        receiver,
                        interface,
                        &walk,
                    )?;
                    #[cfg(any(test, feature = "test-support"))]
                    if satisfaction.is_some() {
                        forward_satisfaction_stop_probe::fire(session);
                    }
                    match satisfaction {
                        Some(result) if result.outcome == GoMethodSatisfaction::Satisfies => {
                            answer.parents.push(GoDirectSupertype {
                                origin: GoSupertypeOrigin::Structural,
                                targets: vec![interface],
                                completion: ResolutionCompletion::Complete,
                                open_reason: None,
                            });
                            satisfied = true;
                            break;
                        }
                        Some(result) => {
                            if let GoMethodSatisfaction::Inconclusive(reason) = result.outcome {
                                unsettled.push(reason);
                            }
                        }
                        None => unsettled.push("Go forward admission unavailable"),
                    }
                }
                if !satisfied && !unsettled.is_empty() {
                    forward_open_reasons.extend(unsettled);
                    complete = false;
                }
            }
            walk.check()?;
            if !complete {
                forward_open_reasons.push("forward candidate coverage is incomplete");
            }
            answer.forward_satisfaction_enumerated = complete && forward_open_reasons.is_empty();
            Ok(())
        })();
        match outcome {
            Ok(()) => {}
            Err(GoHierarchyExit::Store(error)) => return Err(error),
            Err(GoHierarchyExit::Stopped(cause)) => {
                let reason = match cause {
                    GoHierarchyStopCause::Cancelled => "hierarchy request cancelled",
                    GoHierarchyStopCause::BudgetExceeded => "hierarchy budget exceeded",
                    GoHierarchyStopCause::SessionUnavailable => "hierarchy session unavailable",
                };
                forward_open_reasons.push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                forward_open_reasons.push(reason);
                forward_open_reasons.push(forward_phase);
                if forward_phase != "forward satisfaction was stopped" {
                    forward_open_reasons.push("forward satisfaction was stopped");
                }
                if !embeddings_completed {
                    answer.open_reasons.push(GO_HIERARCHY_TERMINAL_STOP_REASON);
                    answer.open_reasons.push(reason);
                }
                answer.forward_satisfaction_enumerated = false;
            }
        }
        answer.forward_open_reasons.extend(forward_open_reasons);
        Ok(answer)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_direct_embeddings_walk(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        walk: &GoHierarchyWalk<'_>,
        answer: &mut GoDirectSupertypeAnswer,
    ) -> GoHierarchyWalkResult<()> {
        let cancellation = walk.cancellation;
        walk.step()?;
        let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
            answer
                .open_reasons
                .push("type has no selected declaration identity");
            return Ok(());
        };
        let support =
            self.go_type_supports_effective(context_id, source_role, definition, cancellation)?;
        walk.check()?;
        match support {
            GoTypeSupport::Supported => {}
            GoTypeSupport::Open => {
                answer
                    .open_reasons
                    .push("alias endpoint has no selected declaration identity");
                return Ok(());
            }
            GoTypeSupport::Unsupported => {
                answer
                    .open_reasons
                    .push("type has no selected declaration identity");
                return Ok(());
            }
        }
        let mount = self
            .ready
            .inventory
            .mount_record_by_ordinal(SelectedResolutionMountOrdinal::new(ordinal))?;
        let path = mount.persisted_relative_path();
        let role = match self.go_file_statement_role(context_id, source_role, ordinal, cancellation)
        {
            Ok(role) => role.expect("a supported declaration has a readable file"),
            Err(super::go_world::GoReadError::Cancelled) => {
                return Err(GoHierarchyExit::Stopped(walk.stop_cause()));
            }
            Err(super::go_world::GoReadError::Store(error)) => {
                return Err(GoHierarchyExit::Store(error));
            }
        };
        let connection = self.ready.inventory.connection();
        let mut statement = connection.prepare_cached(GO_DIRECT_EMBEDDINGS_SQL.as_str())?;
        let embedded = statement
            .query_map(params![ordinal, key, context_id, role], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Option<i64>>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(statement);
        let mut references = Vec::new();
        for (blob_id, type_id) in embedded {
            walk.step()?;
            let Some(type_id) = type_id else {
                answer.parents.push(GoDirectSupertype {
                    origin: GoSupertypeOrigin::UnresolvedEmbedding,
                    targets: Vec::new(),
                    completion: ResolutionCompletion::Complete,
                    open_reason: Some("embedded type has no selected type term"),
                });
                continue;
            };
            let mut statement = connection.prepare_cached(GO_EMBEDDED_REFERENCE_SQL.as_str())?;
            let sites = statement
                .query_map(params![blob_id, type_id], |row| row.get::<_, u32>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if sites.len() != 1 {
                answer.parents.push(GoDirectSupertype {
                    origin: GoSupertypeOrigin::UnresolvedEmbedding,
                    targets: Vec::new(),
                    completion: ResolutionCompletion::Complete,
                    open_reason: Some("embedded type has no unique selected native reference"),
                });
                continue;
            }
            references.push(SemanticId::local(ordinal, sites[0]));
        }
        if references.is_empty() {
            walk.check()?;
            return Ok(());
        }
        let bindings = match self.with_go_hierarchy_forward_at_path(
            context_id,
            source_role,
            SelectedResolutionMountOrdinal::new(ordinal),
            path,
            walk,
            |forward| {
                let mut bindings = Vec::new();
                for reference in references {
                    let binding = Self::go_checked_hierarchy_reference(forward, reference, walk)?;
                    bindings.push((reference, binding.binding().clone()));
                }
                Ok(bindings)
            },
        )? {
            Ok(bindings) => bindings,
            Err(GoHierarchyForwardUnavailable::ImportContext) => {
                answer.open_reasons.push("Go import context is unavailable");
                return Ok(());
            }
            Err(GoHierarchyForwardUnavailable::ForwardAdmission) => {
                answer.open_reasons.push("Go forward admission unavailable");
                return Ok(());
            }
        };
        for (reference, binding) in bindings {
            walk.check()?;
            let mut targets = binding.targets().to_vec();
            let mut support = GoTypeSupport::Supported;
            for &target in &targets {
                let target_support =
                    self.go_type_supports_effective(context_id, source_role, target, cancellation)?;
                walk.check()?;
                match target_support {
                    GoTypeSupport::Unsupported => support = GoTypeSupport::Unsupported,
                    GoTypeSupport::Open if support == GoTypeSupport::Supported => {
                        support = GoTypeSupport::Open;
                    }
                    _ => {}
                }
            }
            let mut alias_reason = None;
            if targets.len() == 1 && support == GoTypeSupport::Open {
                match self.go_alias_chain_terminal(context_id, source_role, reference, walk)? {
                    Ok(GoAliasTerminal::Selected(terminal, _, _)) => {
                        targets = vec![terminal];
                        support = GoTypeSupport::Supported;
                    }
                    Ok(GoAliasTerminal::Universe(_) | GoAliasTerminal::StructuralNonMatch) => {
                        alias_reason = Some("alias target is outside the mounted workspace");
                    }
                    Err(reason) => alias_reason = Some(reason),
                }
            }
            let open_reason = if binding.completion() != &ResolutionCompletion::Complete {
                Some("embedded type native resolution is incomplete")
            } else if targets.is_empty() {
                Some("embedded type has no selected target")
            } else if alias_reason.is_some() {
                alias_reason
            } else if support == GoTypeSupport::Open {
                Some("alias endpoint has no selected declaration identity")
            } else if support == GoTypeSupport::Unsupported {
                Some("embedded target has no selected declaration identity")
            } else {
                None
            };
            answer.parents.push(GoDirectSupertype {
                origin: GoSupertypeOrigin::Embedding { reference },
                targets,
                completion: binding.completion().clone(),
                open_reason,
            });
        }
        walk.check()?;
        Ok(())
    }

    fn go_interface_alias_support(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<GoTypeSupport> {
        let declarations = self
            .ready
            .typed_source()
            .go_member_declarations(&[definition], cancellation)?;
        if go_token_stopped(cancellation) {
            return Ok(GoTypeSupport::Open);
        }
        Ok(
            if declarations.is_some_and(|declarations| {
                declarations.iter().any(|declaration| {
                    declaration.definition == definition
                        && matches!(
                            declaration.kind,
                            crate::analyzer::resolution::GoMemberDeclarationKind::Interface { .. }
                        )
                })
            }) {
                GoTypeSupport::Supported
            } else {
                GoTypeSupport::Open
            },
        )
    }

    /// Check the selected declaration and its source role without enumerating
    /// any other type. A missing selected declaration is not a negative proof
    /// about an incomplete workspace selection.
    pub fn go_type_supports(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<GoTypeSupport> {
        let effective = self
            .go_effective_cancellation(cancellation)
            .child_stopping_at_soft_deadline();
        self.go_type_supports_effective(context_id, source_role, definition, &effective)
    }

    #[expect(clippy::disallowed_methods, reason = "#12820: unmigrated answer read")]
    fn go_type_supports_effective(
        &self,
        context_id: i64,
        source_role: &str,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> Result<GoTypeSupport> {
        if go_token_stopped(cancellation) || go_hierarchy_excluded_caller(source_role).is_some() {
            return Ok(GoTypeSupport::Open);
        }
        let (Some(ordinal), Some(key)) = (definition.ordinal(), definition.local_key()) else {
            return Ok(GoTypeSupport::Unsupported);
        };
        let role = match self.go_file_statement_role(context_id, source_role, ordinal, cancellation)
        {
            Ok(Some(role)) => role,
            Ok(None) | Err(super::go_world::GoReadError::Cancelled) => {
                return Ok(GoTypeSupport::Open);
            }
            Err(super::go_world::GoReadError::Store(error)) => return Err(error),
        };
        #[cfg(any(test, feature = "test-support"))]
        walk_stop_probe::support_sql();
        let row: Option<i64> = self
            .ready
            .inventory
            .connection()
            .prepare_cached(GO_TYPE_SUPPORT_SQL.as_str())?
            .query_row(params![ordinal, key, context_id, role], |row| row.get(0))
            .optional()?;
        if go_token_stopped(cancellation) {
            return Ok(GoTypeSupport::Open);
        }
        if row == Some(1) {
            return self.go_interface_alias_support(definition, cancellation);
        }
        if row.is_none() {
            let alias: Option<i64> = self
                .ready
                .inventory
                .connection()
                .prepare_cached(GO_ALIAS_WITHOUT_BRIDGE_SQL.as_str())?
                .query_row(params![ordinal, key, context_id, role], |row| row.get(0))
                .optional()?;
            if alias.is_some() {
                return self.go_interface_alias_support(definition, cancellation);
            }
        }
        if go_token_stopped(cancellation) {
            return Ok(GoTypeSupport::Open);
        }
        Ok(match row {
            Some(0) => GoTypeSupport::Supported,
            Some(_) => GoTypeSupport::Open,
            None => GoTypeSupport::Unsupported,
        })
    }
}

/// Keyed by mount and semantic definition. The selected file lookup is
/// correlated to that mount, so SQLite need not materialize the source view.
pub(crate) static GO_TYPE_SUPPORT_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
            r#"SELECT CASE WHEN alias.declaration_id IS NOT NULL THEN 1 ELSE 0 END
               FROM temp.selected_resolution_mounts AS mount
               JOIN temp.selected_resolution_scope_mounts AS scope
                 ON scope.mount_ordinal=mount.mount_ordinal
               JOIN main.resolution_semantic_sites AS semantic
                 ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2
                AND semantic.semantic_role='definition'
               JOIN main.source_native_declaration_bridges AS bridge
                 ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
               LEFT JOIN main.source_go_type_declarations AS declaration
                 ON declaration.blob_id=bridge.blob_id
                AND declaration.declaration_id=bridge.declaration_id
               LEFT JOIN main.source_go_aliases AS alias
                 ON alias.blob_id=bridge.blob_id
                AND alias.declaration_id=bridge.declaration_id
               JOIN ({}) AS file ON file.file_version_id=coalesce(mount.file_version_id,
                 (SELECT placement.file_version_id FROM temp.selected_go_transient_placements AS placement
                  WHERE placement.mount_ordinal=mount.mount_ordinal))
                AND file.context_id=?3 AND file.source_role IN ('go',?4)
               WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
                 AND (declaration.declaration_id IS NOT NULL OR alias.declaration_id IS NOT NULL)
               LIMIT 1"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    },
);

pub(crate) static GO_ALIAS_WITHOUT_BRIDGE_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"SELECT 1
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN main.resolution_package_members member INDEXED BY resolution_package_members_definition
             ON member.blob_id=mount.blob_id AND member.definition_key=?2 AND member.namespace='type'
            JOIN main.resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id
             AND catalog.local_key=member.lookup_key
            JOIN main.resolution_identities identity ON identity.id=catalog.shared_identity
            JOIN main.source_go_aliases alias ON alias.blob_id=member.blob_id
             AND alias.name=identity.spelling
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?3 AND file.source_role IN ('go',?4)
            WHERE mount.mount_ordinal=?1 AND mount.storage_language='go' LIMIT 1"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) static GO_DIRECT_EMBEDDINGS_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
            r#"WITH owner(blob_id,type_id) AS (
          SELECT declaration.blob_id,declaration.type_id
          FROM temp.selected_resolution_mounts mount
          JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
          JOIN main.resolution_semantic_sites semantic
            ON semantic.blob_id=mount.blob_id AND semantic.semantic_key=?2
           AND semantic.semantic_role='definition'
          JOIN main.source_native_declaration_bridges bridge
            ON bridge.blob_id=semantic.blob_id AND bridge.source_site=semantic.source_site
          JOIN main.source_go_type_declarations declaration
            ON declaration.blob_id=bridge.blob_id AND declaration.declaration_id=bridge.declaration_id
          JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
            (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
             WHERE placement.mount_ordinal=mount.mount_ordinal))
           AND file.context_id=?3 AND file.source_role IN ('go',?4)
          WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
        ), embedded(blob_id,type_id,position) AS (
          SELECT element.blob_id,element.type_id,element.ordinal
          FROM owner JOIN main.source_go_embeddings element INDEXED BY source_go_embeddings_by_owner
            ON element.blob_id=owner.blob_id AND element.owner_type_id=owner.type_id
        )
        SELECT blob_id,type_id FROM embedded ORDER BY position,type_id"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    },
);

/// A selected alias declaration's source target. The reference site is read
/// separately through GO_EMBEDDED_REFERENCE_SQL and resolved by the caller.
pub(crate) static GO_ALIAS_TARGET_TYPE_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        format!(
            r#"SELECT alias.blob_id,alias.target_type_id
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN main.resolution_package_members member INDEXED BY resolution_package_members_definition
             ON member.blob_id=mount.blob_id AND member.definition_key=?2 AND member.namespace='type'
            JOIN main.resolution_semantic_catalog catalog ON catalog.blob_id=member.blob_id
             AND catalog.local_key=member.lookup_key
            JOIN main.resolution_identities identity ON identity.id=catalog.shared_identity
            JOIN main.source_go_aliases alias ON alias.blob_id=member.blob_id
             AND alias.name=identity.spelling
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?3 AND file.source_role IN ('go',?4)
            WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    },
);

/// The wrapper depth at which `go_source_type_head_sql` stops. A head row at
/// this depth that is still a traversable wrapper means the walk was cut.
const GO_SOURCE_TYPE_HEAD_DEPTH: &str =
    crate::analyzer::store::selected_read::queries::go::go_head_depth!();

/// Walk source type wrappers structurally from a caller-supplied seed. Carry
/// the caller's owner and request identities through the same walk used for
/// reference mapping, inverse nomination and alias-literal classification.
pub(crate) fn go_source_type_head_sql(seed: &str, carried_columns: &[&str]) -> String {
    go_source_type_head_with_tables_sql(
        seed,
        carried_columns,
        "main.source_go_types",
        "main.source_go_type_children",
        "JOIN",
        "",
    )
}

fn go_source_type_head_with_tables_sql(
    seed: &str,
    carried_columns: &[&str],
    types: &str,
    children: &str,
    relation_join: &str,
    leading_ctes: &str,
) -> String {
    let extra_column = carried_columns
        .iter()
        .map(|column| format!(",{column}"))
        .collect::<String>();
    let extra_value = carried_columns
        .iter()
        .map(|column| format!(",head.{column}"))
        .collect::<String>();
    let extra_seed = carried_columns
        .iter()
        .map(|column| format!(",input.{column}"))
        .collect::<String>();
    use crate::analyzer::store::selected_read::queries::go::{
        go_element_wrapper_kinds, go_head_depth, go_head_single_child, go_shared_type_head,
        go_unary_wrapper_kinds,
    };
    let single_child = if leading_ctes.is_empty() {
        format!(go_head_single_child!("{children}"), children = children)
    } else {
        format!(
            "(wrapper.blob_id,wrapper.type_id) NOT IN (\n    SELECT sibling.blob_id,sibling.type_id FROM {children} sibling\n    WHERE sibling.ordinal=1 AND sibling.type_id IS NOT NULL)"
        )
    };
    format!(
        go_shared_type_head!(
            "{leading_ctes}",
            "{seed}",
            "{extra_column}",
            "{extra_seed}",
            "{extra_value}",
            "",
            "",
            "",
            "",
            "{relation_join}",
            "{types}",
            "{children}",
            "{single_child}"
        ),
        leading_ctes = leading_ctes,
        seed = seed,
        extra_column = extra_column,
        extra_seed = extra_seed,
        extra_value = extra_value,
        relation_join = relation_join,
        types = types,
        children = children,
        single_child = single_child
    )
}

// The alias identity transfer connects its definition to the synthetic
// literal definition. Hierarchy requests have no selected definition key:
// resolve the alias spelling first rather than walking all package members in
// the blob for every alias head.
const GO_ALIAS_MEMBERS_BY_SPELLING: &str = r#"
          CROSS JOIN main.resolution_identities alias_identity INDEXED BY resolution_identities_spelling
           ON alias_identity.spelling=alias.name
          CROSS JOIN main.resolution_semantic_catalog alias_lookup INDEXED BY resolution_semantic_catalog_shared_identity
           ON alias_lookup.shared_identity=alias_identity.id AND alias_lookup.blob_id=alias.blob_id
          CROSS JOIN main.resolution_package_members alias_member INDEXED BY resolution_package_members_lookup
           ON alias_member.blob_id=alias.blob_id AND alias_member.lookup_key=alias_lookup.local_key
           AND alias_member.namespace='type'"#;

const GO_ALIAS_MEMBERS_BY_DEFINITION: &str = r#"
          CROSS JOIN main.resolution_package_members alias_member INDEXED BY resolution_package_members_definition
           ON alias_member.blob_id=alias.blob_id AND alias_member.namespace='type'
           AND alias_member.definition_key=head.requested_definition_key
          CROSS JOIN main.resolution_semantic_catalog alias_lookup
           ON alias_lookup.blob_id=alias_member.blob_id
           AND alias_lookup.local_key=alias_member.lookup_key
          CROSS JOIN main.resolution_identities alias_identity
           ON alias_identity.id=alias_lookup.shared_identity
           AND alias_identity.spelling=alias.name"#;

pub(crate) fn go_alias_literal_method_pairs_sql(seed: &str) -> String {
    go_alias_literal_method_pairs_from_head_sql(
        &go_source_type_head_sql(seed, &["alias_declaration_id"]),
        GO_ALIAS_MEMBERS_BY_SPELLING,
    )
}

// Typed requests carry the selected definition through the wrapper walk, so
// each surviving head seeks its own package member rather than a whole blob.
pub(crate) fn go_requested_alias_literal_method_pairs_sql(seed: &str) -> String {
    go_alias_literal_method_pairs_from_head_sql(
        &go_source_type_head_sql(seed, &["alias_declaration_id", "requested_definition_key"]),
        GO_ALIAS_MEMBERS_BY_DEFINITION,
    )
}

fn go_alias_literal_method_pairs_from_head_sql(head: &str, member_joins: &str) -> String {
    format!(
        r#"{head}, alias_method_pairs AS (SELECT DISTINCT head.blob_id, alias_member.definition_key AS alias_key,
                 owner.definition_semantic_key AS method_key, owner.member_name
          FROM head
          CROSS JOIN main.source_go_types literal ON literal.blob_id=head.blob_id
           AND literal.type_id=head.type_id AND literal.kind=13
           AND head.pointer_hops=0
          CROSS JOIN main.source_go_aliases alias ON alias.blob_id=head.blob_id
           AND alias.declaration_id=head.alias_declaration_id
{member_joins}
          -- A duplicate source alias name cannot identify which target the
          -- package-member definition denotes.
          AND NOT EXISTS (SELECT 1 FROM main.source_go_aliases other
           WHERE other.blob_id=alias.blob_id AND other.name=alias.name
             AND other.declaration_id<>alias.declaration_id)
          CROSS JOIN main.resolution_declaration_types alias_type
           ON alias_type.blob_id=alias_member.blob_id
           AND alias_type.definition=alias_member.definition_key AND alias_type.role=3
          CROSS JOIN main.resolution_type_transfers transfer
           ON transfer.blob_id=alias_type.blob_id
           AND transfer.target_slot=alias_type.slot AND transfer.kind=0
           AND transfer.indirection_delta=0
          JOIN main.resolution_declaration_types literal_type
           ON literal_type.blob_id=transfer.blob_id
           AND literal_type.slot=transfer.source_slot AND literal_type.role=3
          -- The literal owns embedded edges too; direct methods alone cannot
          -- close an alias whose literal has an embedded term.
          AND NOT EXISTS (SELECT 1 FROM main.resolution_supertypes embedded
           WHERE embedded.blob_id=literal_type.blob_id
             AND embedded.definition=literal_type.definition)
          -- Type-set and constraint terms publish this gap on the literal
          -- site without a supertype row. They cannot close a method set.
          AND NOT EXISTS (SELECT 1 FROM main.resolution_semantic_sites literal_site
           JOIN main.resolution_gap_reasons reason ON reason.blob_id=literal_site.blob_id
            AND reason.site=literal_site.source_site AND reason.origin={}
           WHERE literal_site.blob_id=literal_type.blob_id
             AND literal_site.semantic_key=literal_type.definition
             AND literal_site.semantic_role='definition')
          CROSS JOIN main.resolution_member_owner_properties owner
           ON owner.blob_id=literal_type.blob_id
           AND owner.owner_definition_semantic_key=literal_type.definition
           AND owner.member_kind='method')"#,
        crate::analyzer::store::resolution_prepare::resolution_rows::gap_origin_code(
            crate::analyzer::resolution::LoweringGapOrigin::Extracted(
                ResolutionGapKind::UnsupportedHierarchyTraversal,
            ),
        )
    )
}

// A relation-42 method owned by an anonymous literal remains open unless the
// exact alias/method pair was projected. Named interfaces have a named source declaration.
pub(crate) static GO_UNPROJECTED_INTERFACE_METHOD_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        go_unprojected_interface_method_sql(GoNominationNamespace::RawTables)
    });

pub(in crate::analyzer::store) fn go_unprojected_interface_method_sql(
    namespace: GoNominationNamespace,
) -> String {
    let (head, projection, owner_source, member_predicate, excluded, closing) = match namespace {
        GoNominationNamespace::RawTables => (
            go_alias_literal_method_pairs_sql(
                "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM main.source_go_aliases alias WHERE alias.blob_id=?1 AND alias.target_type_id IS NOT NULL",
            ),
            "SELECT EXISTS (\n SELECT 1",
            "main.resolution_member_owner_properties owner",
            "owner.blob_id=?1 AND owner.member_name=?2\n  AND ",
            "  AND (?3 IS NULL OR owner.definition_semantic_key<>?3)\n",
            ")",
        ),
    };
    format!(
        r#"{head}
{projection} FROM {owner_source}
 JOIN main.resolution_declaration_types literal_type
  ON literal_type.blob_id=owner.blob_id
  AND literal_type.definition=owner.owner_definition_semantic_key
  AND literal_type.role=3
 JOIN main.resolution_semantic_sites literal_site
  ON literal_site.blob_id=owner.blob_id
  AND literal_site.semantic_key=owner.owner_definition_semantic_key
  AND literal_site.semantic_role='definition'
 LEFT JOIN main.source_native_declaration_bridges bridge
  ON bridge.blob_id=literal_site.blob_id
  AND bridge.source_site=literal_site.source_site
 LEFT JOIN main.source_declarations named
  ON named.blob_id=bridge.blob_id
  AND named.declaration_id=bridge.declaration_id
  AND named.name_occurrence_id IS NOT NULL
 WHERE {member_predicate}owner.member_kind='method' AND named.declaration_id IS NULL
{excluded}  AND NOT EXISTS (SELECT 1 FROM alias_method_pairs pair
   WHERE pair.blob_id=owner.blob_id
    AND pair.method_key=owner.definition_semantic_key)
{closing}"#
    )
}

pub(crate) static GO_EMBEDDED_REFERENCE_SQL: std::sync::LazyLock<String> = std::sync::LazyLock::new(
    || {
        use crate::analyzer::store::selected_read::queries::go::go_named_reference_sql;
        format!(
            "{}{}",
            go_source_type_head_sql("SELECT ?1,?2,0", &[]),
            go_named_reference_sql!(
                ", named AS (",
                "FROM head JOIN main.source_go_types type ON type.blob_id=?1 AND type.type_id=head.type_id",
                "?1"
            )
        )
    },
);

pub(crate) static GO_INVERSE_EMBEDDING_OWNERS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| go_inverse_embedding_owners_sql(GoNominationNamespace::RawTables));

pub(in crate::analyzer::store) fn go_inverse_embedding_owners_sql(
    namespace: GoNominationNamespace,
) -> String {
    let (
        head,
        between,
        projection,
        types,
        blob,
        names,
        name_predicate,
        declarations,
        bridges,
        semantic_sites,
        ordering,
        relation_join,
        owner_alias,
    ) = match namespace {
        GoNominationNamespace::RawTables => (
            go_source_type_head_sql(
                "SELECT embedding.blob_id,embedding.type_id,0,embedding.owner_type_id FROM main.source_go_embeddings embedding WHERE embedding.blob_id=?1",
                &["owner_type_id"],
            ),
            "",
            "semantic.semantic_key",
            "main.source_go_types",
            "?1",
            "main.source_go_type_names",
            " AND name.name=?2",
            "main.source_go_type_declarations",
            "main.source_native_declaration_bridges",
            "main.resolution_semantic_sites",
            "ORDER BY semantic.semantic_key",
            "JOIN",
            "owner",
        ),
    };
    let last_name = match namespace {
        GoNominationNamespace::RawTables => format!(
            r#"NOT EXISTS (SELECT 1 FROM {names} later
   WHERE later.blob_id=name.blob_id AND later.type_id=name.type_id AND later.ordinal>name.ordinal)"#
        ),
    };
    format!(
        r#"{head}{between}
SELECT DISTINCT {projection}
FROM head
{relation_join} {types} type ON type.blob_id={blob} AND type.type_id=head.type_id AND type.kind=0
{relation_join} {names} name ON name.blob_id=type.blob_id
 AND name.type_id=type.type_id{name_predicate}
 AND {last_name}
{relation_join} {declarations} {owner_alias} ON {owner_alias}.blob_id=type.blob_id
 AND {owner_alias}.type_id=head.owner_type_id
{relation_join} {bridges} bridge ON bridge.blob_id={owner_alias}.blob_id
 AND bridge.declaration_id={owner_alias}.declaration_id
{relation_join} {semantic_sites} semantic ON semantic.blob_id=bridge.blob_id
 AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition'
{ordering}
"#
    )
}

pub(crate) static GO_METHOD_LOOKUP_COUNT_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"
SELECT COUNT(*) FROM main.resolution_typed_fact_lookups l
 INDEXED BY resolution_typed_fact_lookups_identity
WHERE l.relation=22 AND l.identity_id=?1 AND EXISTS (
 SELECT 1
 FROM temp.selected_resolution_mounts mount INDEXED BY selected_resolution_mounts_blob_ordinal
 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
 JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
   (SELECT p.file_version_id FROM temp.selected_go_transient_placements p
    WHERE p.mount_ordinal=mount.mount_ordinal))
 WHERE mount.blob_id=l.blob_id AND mount.storage_language='go'
   AND file.context_id=?2 AND file.source_role<>'ignored'
)
"#,
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) static GO_METHOD_INTERFACE_OWNERS_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| go_method_interface_owners_sql(GoNominationNamespace::RawTables));

pub(in crate::analyzer::store) fn go_method_interface_owners_sql(
    namespace: GoNominationNamespace,
) -> String {
    let (
        prefix,
        suffix,
        declarations,
        types,
        callables,
        bridges,
        semantic_sites,
        member_blob,
        callable_index,
        method_predicate,
        relation_join,
    ) = match namespace {
        GoNominationNamespace::RawTables => (
            format!(
                r#"{}
            SELECT DISTINCT semantic.semantic_key
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
"#,
                go_alias_literal_method_pairs_sql(
                    "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM main.source_go_aliases alias WHERE alias.blob_id=?2 AND alias.target_type_id IS NOT NULL"
                )
            ),
            format!(
                r#"            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?4 AND file.source_role IN ('go',?5)
            WHERE mount.mount_ordinal=?1 AND mount.blob_id=?2 AND mount.storage_language='go'
            UNION
            SELECT pair.alias_key
            FROM alias_method_pairs pair
            JOIN temp.selected_resolution_mounts mount ON mount.blob_id=pair.blob_id
             AND mount.mount_ordinal=?1 AND mount.storage_language='go'
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?4 AND file.source_role IN ('go',?5)
            WHERE pair.member_name=?3
            ORDER BY 1"#,
                super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
                super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
            ),
            "main.source_go_type_declarations",
            "main.source_go_types",
            "main.source_go_callables",
            "main.source_native_declaration_bridges",
            "main.resolution_semantic_sites",
            "mount.blob_id",
            " INDEXED BY source_go_callables_by_owner",
            "method.name=?3 AND method.is_method=1",
            "JOIN",
        ),
    };
    format!(
        r#"{prefix}            {relation_join} {declarations} declaration ON declaration.blob_id={member_blob}
            {relation_join} {types} type ON type.blob_id=declaration.blob_id
             AND type.type_id=declaration.type_id AND type.kind=13
            {relation_join} {callables} method{callable_index}
             ON method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id
             AND {method_predicate}
            {relation_join} {bridges} bridge ON bridge.blob_id=declaration.blob_id
             AND bridge.declaration_id=declaration.declaration_id
            {relation_join} {semantic_sites} semantic ON semantic.blob_id=bridge.blob_id
             AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition'
{suffix}"#
    )
}

// Exact selected source ownership is independent of a named interface bridge.
const GO_ANONYMOUS_INTERFACE_METHOD_SQL: &str = r#"
SELECT EXISTS(SELECT 1 FROM temp.selected_resolution_mounts mount
 JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
 JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id
  AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
 JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id
  AND bridge.source_site=semantic.source_site
 JOIN main.source_go_callables callable ON callable.blob_id=bridge.blob_id
  AND callable.declaration_id=bridge.declaration_id AND callable.is_method=1
 JOIN main.source_go_types owner ON owner.blob_id=callable.blob_id
  AND owner.type_id=callable.owner_type_id AND owner.kind=13
 WHERE mount.mount_ordinal=?1 AND mount.storage_language='go')"#;

pub(crate) static GO_INTERFACE_OWNER_FOR_METHOD_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"{}
            SELECT owner_semantic.semantic_key
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN main.resolution_semantic_sites method_semantic ON method_semantic.blob_id=mount.blob_id
             AND method_semantic.semantic_key=?2 AND method_semantic.semantic_role='definition'
            JOIN main.source_native_declaration_bridges method_bridge
             ON method_bridge.blob_id=method_semantic.blob_id
             AND method_bridge.source_site=method_semantic.source_site
            JOIN main.source_go_callables method ON method.blob_id=method_bridge.blob_id
             AND method.declaration_id=method_bridge.declaration_id AND method.is_method=1
            JOIN main.source_go_types type ON type.blob_id=method.blob_id
             AND type.type_id=method.owner_type_id AND type.kind=13
            JOIN main.source_go_type_declarations owner ON owner.blob_id=type.blob_id
             AND owner.type_id=type.type_id
            JOIN main.source_native_declaration_bridges owner_bridge ON owner_bridge.blob_id=owner.blob_id
             AND owner_bridge.declaration_id=owner.declaration_id
            JOIN main.resolution_semantic_sites owner_semantic ON owner_semantic.blob_id=owner_bridge.blob_id
             AND owner_semantic.source_site=owner_bridge.source_site AND owner_semantic.semantic_role='definition'
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?3 AND file.source_role IN ('go',?4)
            WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
            UNION
            SELECT pair.alias_key
            FROM alias_method_pairs pair
            JOIN temp.selected_resolution_mounts mount ON mount.blob_id=pair.blob_id
             AND mount.mount_ordinal=?1 AND mount.storage_language='go'
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?3 AND file.source_role IN ('go',?4)
            WHERE pair.method_key=?2
            LIMIT 1"#,
            go_alias_literal_method_pairs_sql(
                "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM temp.selected_resolution_mounts seed_mount JOIN main.source_go_aliases alias ON alias.blob_id=seed_mount.blob_id WHERE seed_mount.mount_ordinal=?1 AND alias.target_type_id IS NOT NULL"
            ),
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

pub(crate) static GO_HIERARCHY_METHOD_IDENTITY_SQL: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| {
        format!(
            r#"{}
            SELECT callable.name,package.package_id
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id
             AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
            JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id
             AND bridge.source_site=semantic.source_site
            JOIN main.source_go_callables callable ON callable.blob_id=bridge.blob_id
             AND callable.declaration_id=bridge.declaration_id AND callable.is_method=1
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?3 AND file.source_role IN ('go',?4)
            JOIN main.go_package_instances package ON package.package_id=file.package_id
             AND package.context_id=?3
            WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
            UNION
            SELECT pair.member_name,package.package_id
            FROM alias_method_pairs pair
            JOIN temp.selected_resolution_mounts mount ON mount.blob_id=pair.blob_id
             AND mount.mount_ordinal=?1 AND mount.storage_language='go'
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?3 AND file.source_role IN ('go',?4)
            JOIN main.go_package_instances package ON package.package_id=file.package_id
             AND package.context_id=?3
            WHERE pair.method_key=?2
            LIMIT 1"#,
            go_alias_literal_method_pairs_sql(
                "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM temp.selected_resolution_mounts seed_mount JOIN main.source_go_aliases alias ON alias.blob_id=seed_mount.blob_id WHERE seed_mount.mount_ordinal=?1 AND alias.target_type_id IS NOT NULL"
            ),
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
            super::go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

#[cfg(test)]
mod nomination_sql_original_text {
    use super::*;
    use crate::analyzer::store::resolution_operation::go_context;
    fn original_head(seed: &str, carried_columns: &[&str]) -> String {
        let extra_column = carried_columns
            .iter()
            .map(|column| format!(",{column}"))
            .collect::<String>();
        let extra_value = carried_columns
            .iter()
            .map(|column| format!(",head.{column}"))
            .collect::<String>();
        let extra_seed = carried_columns
            .iter()
            .map(|column| format!(",input.{column}"))
            .collect::<String>();
        format!(
            r#"WITH RECURSIVE input(blob_id,type_id,depth{extra_column}) AS ({seed}),
head(blob_id,type_id,depth,pointer_hops{extra_column}) AS (
  SELECT input.blob_id,input.type_id,input.depth,0{extra_seed} FROM input
  UNION ALL
  SELECT head.blob_id,child.child1,head.depth+1,
         head.pointer_hops+(child.kind=1){extra_value} FROM head
  JOIN main.source_go_types child ON child.blob_id=head.blob_id AND child.type_id=head.type_id
  WHERE child.kind IN (1,7) AND child.child1 IS NOT NULL AND head.depth<{GO_SOURCE_TYPE_HEAD_DEPTH}
  UNION ALL
  SELECT head.blob_id,element.child_id,head.depth+1,head.pointer_hops{extra_value} FROM head
  JOIN main.source_go_types wrapper ON wrapper.blob_id=head.blob_id AND wrapper.type_id=head.type_id
   AND wrapper.kind IN (8,9,10)
  JOIN main.source_go_type_children element ON element.blob_id=wrapper.blob_id
   AND element.type_id=wrapper.type_id AND element.ordinal=0
  WHERE head.depth<{GO_SOURCE_TYPE_HEAD_DEPTH} AND NOT EXISTS (
    SELECT 1 FROM main.source_go_type_children sibling
    WHERE sibling.blob_id=wrapper.blob_id AND sibling.type_id=wrapper.type_id AND sibling.ordinal=1)
)"#
        )
    }

    static ORIGINAL_OWNER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            r#"WITH RECURSIVE root AS (
          SELECT declaration.blob_id,declaration.type_id,declaration.name,file.package_id
          FROM temp.selected_resolution_mounts mount
          JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
          JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=mount.blob_id
            AND semantic.semantic_key=?2 AND semantic.semantic_role='definition'
          JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=semantic.blob_id
            AND bridge.source_site=semantic.source_site
          JOIN main.source_go_type_declarations declaration ON declaration.blob_id=bridge.blob_id
            AND declaration.declaration_id=bridge.declaration_id
          JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
            (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
             WHERE placement.mount_ordinal=mount.mount_ordinal))
            AND file.context_id=?3 AND file.source_role IN ('go',?4)
          WHERE mount.mount_ordinal=?1 AND mount.storage_language='go'
        ), peers AS (
          SELECT mount.mount_ordinal,mount.blob_id
          FROM temp.selected_resolution_mounts mount
          JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
          JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
            (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
             WHERE placement.mount_ordinal=mount.mount_ordinal))
            AND file.context_id=?3 AND file.source_role IN ('go',?4)
          JOIN root ON root.package_id=file.package_id
          WHERE mount.storage_language='go'
        ), receivers(mount_ordinal,blob_id,declaration_id,type_id) AS MATERIALIZED (
          SELECT peer.mount_ordinal,peer.blob_id,callable.declaration_id,callable.receiver_type_id
          FROM peers peer JOIN main.source_go_callables callable ON callable.blob_id=peer.blob_id
          WHERE callable.is_method=1 AND callable.receiver_type_id IS NOT NULL
          UNION
          SELECT receiver.mount_ordinal,receiver.blob_id,receiver.declaration_id,type.child1
          FROM receivers receiver JOIN main.source_go_types type ON type.blob_id=receiver.blob_id
            AND type.type_id=receiver.type_id WHERE type.child1 IS NOT NULL
        )
        SELECT callable.name FROM peers peer
        JOIN main.source_go_callables callable ON callable.blob_id=peer.blob_id
        JOIN root ON 1=1
        WHERE callable.is_method=1 AND (
          (callable.blob_id=root.blob_id AND callable.owner_type_id=root.type_id)
          OR (peer.mount_ordinal,callable.blob_id,callable.declaration_id) IN (
            SELECT receiver.mount_ordinal,receiver.blob_id,receiver.declaration_id
            FROM receivers receiver
            JOIN main.source_go_type_names receiver_name ON receiver_name.blob_id=receiver.blob_id
              AND receiver_name.type_id=receiver.type_id
            JOIN root ON receiver_name.name=root.name))
        ORDER BY callable.name"#,
            go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
            go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
        )
    });

    static ORIGINAL_INVERSE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "{}{}",
            original_head(
                "SELECT embedding.blob_id,embedding.type_id,0,embedding.owner_type_id FROM main.source_go_embeddings embedding WHERE embedding.blob_id=?1",
                &["owner_type_id"],
            ),
            r#"
SELECT DISTINCT semantic.semantic_key
FROM head
JOIN main.source_go_types type ON type.blob_id=?1 AND type.type_id=head.type_id AND type.kind=0
JOIN main.source_go_type_names name ON name.blob_id=type.blob_id
 AND name.type_id=type.type_id AND name.name=?2
 AND NOT EXISTS (SELECT 1 FROM main.source_go_type_names later
   WHERE later.blob_id=name.blob_id AND later.type_id=name.type_id AND later.ordinal>name.ordinal)
JOIN main.source_go_type_declarations owner ON owner.blob_id=type.blob_id
 AND owner.type_id=head.owner_type_id
JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=owner.blob_id
 AND bridge.declaration_id=owner.declaration_id
JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id
 AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition'
ORDER BY semantic.semantic_key
"#
        )
    });

    static ORIGINAL_INTERFACE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            r#"{}
            SELECT DISTINCT semantic.semantic_key
            FROM temp.selected_resolution_mounts mount
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN main.source_go_type_declarations declaration ON declaration.blob_id=mount.blob_id
            JOIN main.source_go_types type ON type.blob_id=declaration.blob_id
             AND type.type_id=declaration.type_id AND type.kind=13
            JOIN main.source_go_callables method INDEXED BY source_go_callables_by_owner
             ON method.blob_id=declaration.blob_id AND method.owner_type_id=declaration.type_id
             AND method.name=?3 AND method.is_method=1
            JOIN main.source_native_declaration_bridges bridge ON bridge.blob_id=declaration.blob_id
             AND bridge.declaration_id=declaration.declaration_id
            JOIN main.resolution_semantic_sites semantic ON semantic.blob_id=bridge.blob_id
             AND semantic.source_site=bridge.source_site AND semantic.semantic_role='definition'
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?4 AND file.source_role IN ('go',?5)
            WHERE mount.mount_ordinal=?1 AND mount.blob_id=?2 AND mount.storage_language='go'
            UNION
            SELECT pair.alias_key
            FROM alias_method_pairs pair
            JOIN temp.selected_resolution_mounts mount ON mount.blob_id=pair.blob_id
             AND mount.mount_ordinal=?1 AND mount.storage_language='go'
            JOIN temp.selected_resolution_scope_mounts scope ON scope.mount_ordinal=mount.mount_ordinal
            JOIN ({}) file ON file.file_version_id=coalesce(mount.file_version_id,
              (SELECT placement.file_version_id FROM temp.selected_go_transient_placements placement
               WHERE placement.mount_ordinal=mount.mount_ordinal))
             AND file.context_id=?4 AND file.source_role IN ('go',?5)
            WHERE pair.member_name=?3
            ORDER BY 1"#,
            go_alias_literal_method_pairs_sql(
                "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM main.source_go_aliases alias WHERE alias.blob_id=?2 AND alias.target_type_id IS NOT NULL"
            ),
            go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str(),
            go_context::GO_SELECTED_SOURCE_FILE_BY_VERSION.as_str()
        )
    });

    #[test]
    fn raw_singleton_statements_are_byte_identical() {
        let unprojected_original = format!(
            "{}{}",
            go_alias_literal_method_pairs_sql(
                "SELECT alias.blob_id,alias.target_type_id,0,alias.declaration_id FROM main.source_go_aliases alias WHERE alias.blob_id=?1 AND alias.target_type_id IS NOT NULL"
            ),
            r#"
SELECT EXISTS (
 SELECT 1 FROM main.resolution_member_owner_properties owner
 JOIN main.resolution_declaration_types literal_type
  ON literal_type.blob_id=owner.blob_id
  AND literal_type.definition=owner.owner_definition_semantic_key
  AND literal_type.role=3
 JOIN main.resolution_semantic_sites literal_site
  ON literal_site.blob_id=owner.blob_id
  AND literal_site.semantic_key=owner.owner_definition_semantic_key
  AND literal_site.semantic_role='definition'
 LEFT JOIN main.source_native_declaration_bridges bridge
  ON bridge.blob_id=literal_site.blob_id
  AND bridge.source_site=literal_site.source_site
 LEFT JOIN main.source_declarations named
  ON named.blob_id=bridge.blob_id
  AND named.declaration_id=bridge.declaration_id
  AND named.name_occurrence_id IS NOT NULL
 WHERE owner.blob_id=?1 AND owner.member_name=?2
  AND owner.member_kind='method' AND named.declaration_id IS NULL
  AND (?3 IS NULL OR owner.definition_semantic_key<>?3)
  AND NOT EXISTS (SELECT 1 FROM alias_method_pairs pair
   WHERE pair.blob_id=owner.blob_id
    AND pair.method_key=owner.definition_semantic_key)
)"#
        );
        assert_eq!(
            GO_UNPROJECTED_INTERFACE_METHOD_SQL.as_str(),
            unprojected_original
        );

        assert_eq!(GO_OWNER_METHOD_NAMES_SQL.as_str(), ORIGINAL_OWNER.as_str());
        assert_eq!(
            GO_INVERSE_EMBEDDING_OWNERS_SQL.as_str(),
            ORIGINAL_INVERSE.as_str()
        );
        assert_eq!(
            GO_METHOD_INTERFACE_OWNERS_SQL.as_str(),
            ORIGINAL_INTERFACE.as_str()
        );
        assert_eq!(
            go_source_type_head_sql("SELECT 1,2,0,3", &["owner_type_id"]),
            original_head("SELECT 1,2,0,3", &["owner_type_id"])
        );
    }
}
