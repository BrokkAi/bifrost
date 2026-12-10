use super::CodeQueryRange;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// A family of routes to one event. `held` contains entries common to every
/// member; add the held entries of the selected arms recursively to recover a
/// member's held multiset. List position has no meaning.
///
/// The RQL fields `held_count_min` and `held_count_max` count Proven entries on
/// the member with the fewest and most, respectively. The row's `held.len()`
/// can be less than `held_count_min` when different arms hold different
/// guards. For hazard rules,
/// possibly held is `held_count_max > 0 || !complete`, and never held is
/// `held_count_max == 0 && complete`.
///
/// `open` covers each member's opens, with list details combined as sorted
/// unions. Opens are ordered by kind and detail. For identical kind and detail
/// the location is the least normalized workspace-relative file and range,
/// with None before Some and forward slashes in file paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CodeQueryGuardedPath {
    pub path_id: String,
    pub direction: GuardedPathDirection,
    pub depth: u8,
    pub procedure: GuardedPathProcedureRef,
    pub entry: GuardedPathProcedureRef,
    pub pivot: Option<GuardedPathSiteRef>,
    pub event: GuardedPathEvent,
    #[serde(default)]
    pub collapsed_branches: Vec<GuardedPathCollapsedBranch>,
    pub guards: Vec<GuardedPathGuard>,
    pub calls: Vec<GuardedPathCallFrame>,
    pub prior: Vec<GuardedPathPriorEvent>,
    /// Calls inside a collapsed branch hammock that executed on some, not
    /// necessarily all, routes before the event. Entries are sorted by
    /// `(point, event)` within each call frame, frames in call order: that is
    /// a deterministic order, not an execution order. `prior` keeps its
    /// definite, execution-ordered meaning and never contains these calls.
    #[serde(default)]
    pub may_prior: Vec<GuardedPathMayPriorEvent>,
    /// Decisions this row folds. Each member route takes exactly one arm of
    /// every entry, recursively. Empty for a plain route. Rendered as
    /// `guards[..after_guard] & (arm_1 | arm_2 | ...) & guards[after_guard..]`
    /// across the entries in order.
    #[serde(default)]
    pub alternatives: Vec<GuardedPathAlternatives>,
    /// How many routes the row stands for: the saturating product, over the
    /// folded decisions, of the sum over their arms. 1 for a plain route. A
    /// collapsed branch counts as one route. A budget-exceeded fallback anchor
    /// has no route witness: its stored value is 0 so composition keeps it 0,
    /// but the row projection omits the field there, so no numeric route-count
    /// predicate selects it and composition keeps it absent.
    #[serde(default = "one_route")]
    pub route_count: u64,
    pub held: Vec<GuardedPathHeldValue>,
    pub continuation: GuardedPathContinuation,
    pub loops: Vec<GuardedPathLoopSummary>,
    pub feasibility: GuardedPathFeasibility,
    pub open: Vec<GuardedPathOpenFrontier>,
    /// No open frontier affects this row. Interprocedural expansion follows
    /// workspace callees only: standard-library code that calls back into
    /// user code is not followed, so a panic in a user `Display`, `Debug`,
    /// `io::Write` or `fmt::Write` impl reached through `format!` or
    /// `write!`, in `Clone` through `vec![x; n]`, in `Ord` through sorting, in
    /// `Hash` or `Eq` through hashed collections, or in a `Drop` run inside
    /// std is outside what `complete` covers.
    pub complete: bool,
}

fn one_route() -> u64 {
    1
}

/// One decision whose routes a row folds. Exactly one arm ran on each member route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathAlternatives {
    pub file: Option<String>,
    /// The decision point.
    pub branch: CodeQueryRange,
    /// Where the arms meet; absent when that point has only a synthetic source.
    pub join: Option<CodeQueryRange>,
    /// This decision follows `guards[..after_guard]` of the list that owns it:
    /// the row's `guards`, or the enclosing arm's `guards`.
    pub after_guard: u32,
    /// At least two arms, ordered by their edge sequences (deterministic, not a preference).
    pub arms: Vec<GuardedPathArm>,
}

/// One way through a folded decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathArm {
    /// Conjunction, in arm order.
    pub guards: Vec<GuardedPathGuard>,
    /// Decisions nested inside this arm; `after_guard` indexes this arm's `guards`.
    pub alternatives: Vec<GuardedPathAlternatives>,
    /// Events on this arm, in arm execution order. Calls inside a collapsed
    /// branch of this arm are not listed here; the row's `may_prior` has them.
    pub events: Vec<GuardedPathMayPriorEvent>,
    /// Pure branch collapses inside this arm.
    pub collapsed_branches: Vec<GuardedPathCollapsedBranch>,
    /// Held entries contributed by this arm. These form a multiset; list
    /// position has no meaning.
    #[serde(default)]
    pub held: Vec<GuardedPathHeldValue>,
}

impl CodeQueryGuardedPath {
    /// How many guards a member route carries, fewest and most: the row's own
    /// guards plus, for each folded decision, the guards of the arm taken.
    pub fn guard_count_range(&self) -> (u64, u64) {
        let (low, high) = arm_extent(&self.alternatives, &|arm| arm.guards.len() as u64);
        let own = self.guards.len() as u64;
        (own.saturating_add(low), own.saturating_add(high))
    }

    /// How many prior events a member route carries, fewest and most: the
    /// row's `prior` plus the events of the arm taken in each folded decision.
    pub fn prior_count_range(&self) -> (u64, u64) {
        let (low, high) = arm_extent(&self.alternatives, &|arm| arm.events.len() as u64);
        let own = self.prior.len() as u64;
        (own.saturating_add(low), own.saturating_add(high))
    }

    /// The fewest and most Proven held entries across the member routes.
    pub fn held_count_range(&self) -> (u64, u64) {
        let (low, high) = arm_extent(&self.alternatives, &|arm| {
            arm.held
                .iter()
                .filter(|held| held.status == GuardedPathHeldStatus::Proven)
                .count() as u64
        });
        let own = self
            .held
            .iter()
            .filter(|held| held.status == GuardedPathHeldStatus::Proven)
            .count() as u64;
        (own.saturating_add(low), own.saturating_add(high))
    }

    /// The number of folded decisions, nested ones included.
    pub fn alternatives_total(&self) -> u64 {
        let mut total = 0u64;
        let mut pending: Vec<&GuardedPathAlternatives> = self.alternatives.iter().collect();
        while let Some(alternatives) = pending.pop() {
            total += 1;
            for arm in &alternatives.arms {
                pending.extend(arm.alternatives.iter());
            }
        }
        total
    }
}

/// The fewest and most `weight` an entry list adds to a member route: the sum
/// over the entries of the extreme over each entry's arms of the arm's own
/// weight plus the extent of its nested entries. Iterative, so a deeply nested
/// row cannot overflow the stack.
pub(super) fn arm_extent(
    alternatives: &[GuardedPathAlternatives],
    weight: &dyn Fn(&GuardedPathArm) -> u64,
) -> (u64, u64) {
    struct Frame<'a> {
        entries: &'a [GuardedPathAlternatives],
        entry: usize,
        arm: usize,
        arm_started: bool,
        arm_low: u64,
        arm_high: u64,
        entry_low: u64,
        entry_high: u64,
        total_low: u64,
        total_high: u64,
    }
    fn frame(entries: &[GuardedPathAlternatives]) -> Frame<'_> {
        Frame {
            entries,
            entry: 0,
            arm: 0,
            arm_started: false,
            arm_low: 0,
            arm_high: 0,
            entry_low: u64::MAX,
            entry_high: 0,
            total_low: 0,
            total_high: 0,
        }
    }
    let mut stack = vec![frame(alternatives)];
    loop {
        let top = stack.last_mut().expect("the root frame ends the loop");
        let Some(entry) = top.entries.get(top.entry) else {
            let (low, high) = (top.total_low, top.total_high);
            stack.pop();
            match stack.last_mut() {
                Some(parent) => {
                    parent.arm_low = parent.arm_low.saturating_add(low);
                    parent.arm_high = parent.arm_high.saturating_add(high);
                }
                None => return (low, high),
            }
            continue;
        };
        let Some(arm) = entry.arms.get(top.arm) else {
            let entry_low = if entry.arms.is_empty() {
                0
            } else {
                top.entry_low
            };
            top.total_low = top.total_low.saturating_add(entry_low);
            top.total_high = top.total_high.saturating_add(top.entry_high);
            top.entry += 1;
            top.arm = 0;
            top.entry_low = u64::MAX;
            top.entry_high = 0;
            continue;
        };
        if top.arm_started {
            top.entry_low = top.entry_low.min(top.arm_low);
            top.entry_high = top.entry_high.max(top.arm_high);
            top.arm += 1;
            top.arm_started = false;
        } else {
            top.arm_started = true;
            top.arm_low = weight(arm);
            top.arm_high = top.arm_low;
            let child = frame(&arm.alternatives);
            stack.push(child);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathProcedureRef {
    pub file: String,
    pub name: String,
    pub range: Option<CodeQueryRange>,
    pub declaration_id: Option<String>,
    pub procedure_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathSiteRef {
    pub file: String,
    pub range: Option<CodeQueryRange>,
    pub call_site_id: Option<String>,
    pub ast_id: Option<String>,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathEvent {
    pub kind: GuardedPathEventKind,
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub point_id: Option<String>,
    pub containing_invocation: Option<GuardedPathSiteRef>,
    pub target_or_place: Option<String>,
    pub operands: Vec<String>,
    pub async_mode: Option<GuardedPathAsyncMode>,
    pub raise_certainty: Option<GuardedPathRaiseCertainty>,
    pub cfg_gate: Option<String>,
    pub exit_or_panic_origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathGuard {
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub kind: GuardedPathGuardKind,
    pub polarity: Option<bool>,
    pub normalized: Option<String>,
    pub pattern_span: Option<CodeQueryRange>,
    pub pattern_text: Option<String>,
    pub prior_arms_unselected: Vec<CodeQueryRange>,
    pub prior_arm_guards_possible: Vec<CodeQueryRange>,
    pub reaching_defs: Vec<GuardedPathReachingDef>,
    pub avoids_early_exit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathReachingDef {
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub value_version: Option<String>,
    pub origin_kind: String,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathCallFrame {
    pub depth: u8,
    pub call_site: GuardedPathSiteRef,
    pub callee: GuardedPathProcedureRef,
    pub bindings: Vec<GuardedPathBinding>,
    pub async_mode: GuardedPathAsyncMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathBinding {
    pub formal: String,
    pub actual: Option<String>,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathPriorEvent {
    pub kind: GuardedPathEventKind,
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub target_or_place: Option<String>,
    pub ordering: GuardedPathPriorOrdering,
    pub scc_id: Option<u32>,
}

/// A call that may have run before the event on a collapsed branch hammock.
/// It carries no ordering: the arms of the hammock are not enumerated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathMayPriorEvent {
    pub kind: GuardedPathEventKind,
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub target_or_place: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathHeldValue {
    pub binding_name: Option<String>,
    pub place_id: String,
    pub acquired_at: GuardedPathSiteRef,
    pub receiver_or_place: Option<String>,
    pub status: GuardedPathHeldStatus,
    pub proof_basis: GuardedPathHeldProofBasis,
    pub detail: Option<String>,
}

/// Put held entries in a stable order over their wire fields. Multiplicity is
/// preserved and the order has no semantic meaning.
pub fn sort_guarded_path_held(values: &mut [GuardedPathHeldValue]) {
    fn range(value: &GuardedPathHeldValue) -> Option<(usize, usize, usize, usize)> {
        value
            .acquired_at
            .range
            .map(|r| (r.start_line, r.start_column, r.end_line, r.end_column))
    }
    values.sort_by(|a, b| {
        (
            &a.place_id,
            &a.acquired_at.file,
            range(a),
            &a.acquired_at.call_site_id,
            &a.acquired_at.ast_id,
            &a.acquired_at.snippet,
            &a.binding_name,
            &a.receiver_or_place,
            a.status as u8,
            a.proof_basis as u8,
            &a.detail,
        )
            .cmp(&(
                &b.place_id,
                &b.acquired_at.file,
                range(b),
                &b.acquired_at.call_site_id,
                &b.acquired_at.ast_id,
                &b.acquired_at.snippet,
                &b.binding_name,
                &b.receiver_or_place,
                b.status as u8,
                b.proof_basis as u8,
                &b.detail,
            ))
    });
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathContinuation {
    pub kind: GuardedPathContinuationKind,
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub complete: bool,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathLoopSummary {
    pub scc_id: u32,
    pub header_ranges: Vec<CodeQueryRange>,
    pub has_multiple_entries: bool,
    pub contains_event: bool,
    pub cross_iteration_state_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathOpenFrontier {
    pub kind: GuardedPathOpenKind,
    pub file: Option<String>,
    pub range: Option<CodeQueryRange>,
    pub detail: String,
}

// Keep query/column labels aligned with the serialized enum values.
macro_rules! labeled_enum {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($variant),+
        }

        impl $name {
            pub const LABELS: &'static [&'static str] = &[$($label),+];

            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label),+
                }
            }
        }
    };
}

labeled_enum! {
    GuardedPathDirection {
        Outgoing => "outgoing",
        Incoming => "incoming",
    }
}

labeled_enum! {
    GuardedPathEventFilter {
        Call => "call",
        Write => "write",
        Return => "return",
        Raise => "raise",
        All => "all",
    }
}

labeled_enum! {
    GuardedPathEventKind {
        Call => "call",
        Write => "write",
        Return => "return",
        Raise => "raise",
    }
}

labeled_enum! {
    GuardedPathAsyncMode {
        Sync => "sync",
        Awaited => "awaited",
        DeferredConstruction => "deferred_construction",
        DeferredUnverified => "deferred_unverified",
    }
}

labeled_enum! {
    GuardedPathRaiseCertainty {
        ExplicitThrow => "explicit_throw",
        UnconditionalOnEntry => "unconditional_on_entry",
        ConditionalAssertion => "conditional_assertion",
        ConditionalDebugAssertion => "conditional_debug_assertion",
        // A standard print macro panics only when writing to standard
        // output or error fails, for example on a broken pipe.
        ConditionalOutputWriteFailure => "conditional_output_write_failure",
        // `vec![x; n]` panics only when the requested capacity overflows.
        ConditionalCapacityOverflow => "conditional_capacity_overflow",
    }
}

impl GuardedPathRaiseCertainty {
    /// Why execution may continue past a conditional raise, or `None` when
    /// the raise always leaves the procedure.
    pub const fn fallthrough_detail(self) -> Option<&'static str> {
        match self {
            Self::ExplicitThrow | Self::UnconditionalOnEntry => None,
            Self::ConditionalAssertion | Self::ConditionalDebugAssertion => {
                Some("the assertion may hold and execution continues")
            }
            Self::ConditionalOutputWriteFailure => {
                Some("the write may succeed and execution continues")
            }
            Self::ConditionalCapacityOverflow => {
                Some("the requested capacity may fit and execution continues")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardedPathGuardKind {
    Condition,
    PatternTestOpaque,
    SwitchCase,
    SwitchFallthrough,
    MatchArmSelected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardedPathPriorOrdering {
    AlwaysBeforeOnRepresentedGraph,
    SameIterationOrderProven,
    PathPrefixOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardedPathHeldStatus {
    Proven,
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardedPathHeldProofBasis {
    PostEventUse,
    UnreleasedOnPrefixUntilScopeEnd,
    Open,
}

labeled_enum! {
    GuardedPathContinuationKind {
        Fallthrough => "fallthrough",
        Return => "return",
        Raise => "raise",
        ErrorPropagation => "error_propagation",
        Break => "break",
        Continue => "continue",
        Await => "await",
        Cleanup => "cleanup",
        Diverges => "diverges",
        Unknown => "unknown",
    }
}

labeled_enum! {
    GuardedPathFeasibility {
        RepresentedCfgPath => "represented_cfg_path",
        ConstantProven => "constant_proven",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GuardedPathOpenKind {
    GuardedMatchDispatchOpen,
    SwitchFallthroughOpen,
    HeldReplacementUnmodeled,
    HeldForgottenOwner,
    HeldOwnershipEscaped,
    HeldTemporaryLifetimeOpen,
    HeldProjectionUnmodeled,
    LoopCrossIterationHistoryOpen,
    MultiEntryLoopOpen,
    OmittedPredecessorOpen,
    IncompleteDispatch,
    IncompleteCallers,
    UnresolvedContinuation,
    AsyncActivationUnproven,
    MacroIdentityUnresolved,
    WriteOriginUnclassified,
    RecursionCycle,
    DepthBoundReached,
    BudgetExceeded,
    SemanticGap,
    MissingEventLocation,
    HiddenExitOpen,
    ExitOperandOpen,
    OutcomeConstructorUnresolved,
    AsyncBodyFlowOpen,
}

pub(super) fn event_location(event: &GuardedPathEvent) -> String {
    match (&event.file, event.range) {
        (Some(file), Some(range)) => format!("{file}:{}:{}", range.start_line, range.start_column),
        (Some(file), None) => file.clone(),
        (None, _) => "<unknown location>".to_owned(),
    }
}

#[cfg(any(test, feature = "test-support", feature = "query-result-fixtures"))]
pub fn guarded_path_fixture() -> CodeQueryGuardedPath {
    let range = CodeQueryRange {
        start_line: 7,
        start_column: 1,
        end_line: 7,
        end_column: 9,
    };
    let procedure = GuardedPathProcedureRef {
        file: "entry.rs".to_owned(),
        name: "fixture_entry".to_owned(),
        range: None,
        declaration_id: None,
        procedure_id: None,
    };
    CodeQueryGuardedPath {
        path_id: "fixture-path".to_owned(),
        direction: GuardedPathDirection::Incoming,
        depth: 1,
        entry: procedure.clone(),
        pivot: Some(GuardedPathSiteRef {
            file: "pivot.rs".to_owned(),
            range: None,
            call_site_id: None,
            ast_id: None,
            snippet: None,
        }),
        procedure,
        event: GuardedPathEvent {
            kind: GuardedPathEventKind::Raise,
            file: Some("event.rs".to_owned()),
            range: Some(range),
            point_id: None,
            containing_invocation: None,
            target_or_place: None,
            operands: Vec::new(),
            async_mode: None,
            raise_certainty: Some(GuardedPathRaiseCertainty::ExplicitThrow),
            cfg_gate: None,
            exit_or_panic_origin: None,
        },
        collapsed_branches: Vec::new(),
        guards: Vec::new(),
        calls: Vec::new(),
        prior: Vec::new(),
        may_prior: Vec::new(),
        alternatives: Vec::new(),
        route_count: 1,
        held: Vec::new(),
        continuation: GuardedPathContinuation {
            kind: GuardedPathContinuationKind::Raise,
            file: None,
            range: None,
            complete: true,
            detail: None,
        },
        loops: Vec::new(),
        feasibility: GuardedPathFeasibility::RepresentedCfgPath,
        open: Vec::new(),
        complete: true,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GuardedPathCollapsedBranch {
    pub file: Option<String>,
    pub range: CodeQueryRange,
}

#[cfg(test)]
mod held_count_tests {
    use super::*;

    fn held(place: &str, status: GuardedPathHeldStatus) -> GuardedPathHeldValue {
        GuardedPathHeldValue {
            binding_name: Some(place.to_owned()),
            place_id: place.to_owned(),
            acquired_at: GuardedPathSiteRef {
                file: "x.rs".to_owned(),
                range: None,
                call_site_id: None,
                ast_id: None,
                snippet: None,
            },
            receiver_or_place: None,
            status,
            proof_basis: GuardedPathHeldProofBasis::Open,
            detail: None,
        }
    }
    fn arm(held: Vec<GuardedPathHeldValue>) -> GuardedPathArm {
        GuardedPathArm {
            guards: Vec::new(),
            alternatives: Vec::new(),
            events: Vec::new(),
            collapsed_branches: Vec::new(),
            held,
        }
    }
    #[test]
    fn held_extrema_count_proven_per_member() {
        let mut row = guarded_path_fixture();
        row.held.push(held("unknown", GuardedPathHeldStatus::Open));
        row.alternatives.push(GuardedPathAlternatives {
            file: None,
            branch: row.event.range.unwrap(),
            join: None,
            after_guard: 0,
            arms: vec![
                arm(vec![held("a", GuardedPathHeldStatus::Proven)]),
                arm(vec![
                    held("b", GuardedPathHeldStatus::Proven),
                    held("c", GuardedPathHeldStatus::Proven),
                ]),
            ],
        });
        assert_eq!(row.held_count_range(), (1, 2));
        row.alternatives[0].arms.clear();
        assert_eq!(row.held_count_range(), (0, 0));
    }
}
