//! Locks held at a call site (#13611).
//!
//! One procedure's semantics, a set of modeled lock acquisitions and a
//! language-supplied oracle for guard identity hops produce, for each call
//! site, the locks held when the call starts. The algorithm is shared. A
//! language supplies only which calls return their receiver's payload object
//! unchanged (`unwrap`, `expect`, ...); guard ownership and release are read
//! from the semantic IR: the let-bound owner local's `DropFact` and
//! `ScopeEndFact` rows, and an explicit `drop(owner)`.
//!
//! The solver is the CFG gen/kill `reaching_definitions`. For each
//! acquisition `a` there are these definitions:
//!
//! * `held(a)`: generated at the acquire, killed at each release of the owner;
//! * `unheld(a)`: generated at procedure entry and at each release, killed at
//!   the acquire. The lock is must-held where `held(a)` reaches and
//!   `unheld(a)` does not, and may-held where both reach;
//! * one unknown definition per escape of the guard (returned, stored, moved
//!   into a call or another local, captured) and one for a temporary guard.
//!   An origin solve first proves the acquisition can reach each use event;
//!   a reused binding alone is not evidence. Activated escape facts are never
//!   killed, including across cleanup and later loop instances.
//!
//! Every answer is intraprocedural: locks held on entry are not reported.

use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
    CfgAlgorithmError, CfgAlgorithmRequest, CfgAlgorithmWork, GenKillFacts, ReachingSets,
    reaching_definitions,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    CallSiteId, CaptureSource, ExactProcedureIdentity, MemoryAccessKind, MemoryLocationKind,
    ProcedureHandle, ProcedureSemantics, ProgramPointId, ScopeEndAt, SemanticCallSite,
    SemanticCapability, SemanticEffect, SemanticGapId, SemanticGapKind, SemanticGapSubject,
    SemanticLocator, SemanticPlace, SemanticValueKind, ValueFlowKind, ValueId,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockMode {
    Exclusive,
    Shared,
}

impl LockMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exclusive => "exclusive",
            Self::Shared => "shared",
        }
    }
}

/// A workspace call may return a guard that this intraprocedural solve cannot
/// follow into its callee. The uncertainty starts at the returning call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuardReturnBoundary {
    pub call: CallSiteId,
    pub cause: GuardReturnCause,
    pub mode: GuardReturnMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardReturnCause {
    ReturnsLockGuard,
    ReturnTypeUnproven,
}

impl GuardReturnCause {
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReturnsLockGuard => "callee_returns_lock_guard",
            Self::ReturnTypeUnproven => "callee_return_type_unproven",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardReturnMode {
    Exclusive,
    Shared,
    Unknown,
}

impl GuardReturnMode {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Exclusive => "exclusive",
            Self::Shared => "shared",
            Self::Unknown => "unknown",
        }
    }
}

/// One call bound to a modeled `lock_acquire` effect. `lock` is the caller's
/// value for the modeled lock port (the receiver or an argument).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockAcquisition {
    pub call: CallSiteId,
    pub lock: ValueId,
    /// Actual call port supplying the lock, preserved for site projection.
    pub lock_port: LockActualPort,
    /// Stable identity of the modeled input port, including its projection.
    pub modeled_port: brokk_bifrost_analysis::analyzer::semantic::StableDigest,
    pub mode: LockMode,
    pub binding: AcquireBinding,
    /// The resolved language hook proves the returned value owns the lock.
    pub guard_owned: bool,
    /// The certified owning acquisition may return without acquiring.
    pub may_fail: bool,
}

/// The source role of the caller value bound to a modeled lock port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockActualPort {
    Receiver,
    Argument(usize),
}

/// How firmly a call is bound to a modeled `lock_acquire`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AcquireBinding {
    /// The call's dispatch proved the exact modeled callee.
    Proven,
    /// The call's dispatch is refused or open and reports no target, and an
    /// activated model acquires a lock through a member of its shape. The
    /// call may or may not acquire; from it onward the held state of its lock
    /// is unknown. Never must or may.
    DispatchUnprovenCandidate,
    /// The call's dispatch proved an exact callee, but its reviewed lock
    /// model is partial or ambiguous. Unknown from the call onward, like a
    /// candidate, with its own cause.
    ModelIncomplete,
    /// The modeled lock lies behind a heap projection the solver cannot bind.
    ProjectedHeapPortNotModeled,
}

/// Language hook: whether a call returns, unchanged, the Ok or Some payload
/// object of its receiver. This is an identity-preserving move of the
/// payload, not a value transfer: the result is the same object the receiver
/// wrapped. The caller resolves the callee exactly; a call it cannot resolve
/// is not a hop.
pub trait ReceiverPayloadHops {
    fn receiver_payload_hop(
        &mut self,
        call: &SemanticCallSite,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<GuardPayloadHop, CfgAlgorithmError<ProgramPointId>>;

    /// Whether `value` is the success payload an error-propagation operator
    /// (`?`) extracts from its operand. Like a hop, it keeps the object.
    fn is_error_propagation_payload(&mut self, _value: ValueId) -> bool {
        false
    }

    /// Whether an address value is mutable; None means it cannot be proven.
    fn mutable_address_kind(&mut self, _value: ValueId) -> Option<bool> {
        None
    }

    /// A raw mutable pointer cast can preserve an earlier address beyond a borrow.
    fn is_mutable_raw_cast(
        &self,
        _source: brokk_bifrost_analysis::analyzer::semantic::SourceMappingId,
    ) -> bool {
        false
    }

    /// Binding spans selected from the source arguments of an opaque macro.
    fn opaque_macro_bindings(
        &self,
        _source: brokk_bifrost_analysis::analyzer::semantic::SourceMappingId,
    ) -> &[brokk_bifrost_analysis::analyzer::languages::MacroBindingUse] {
        &[]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardPayloadHop {
    Identity,
    PoisonCallbackUnproven,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EscapeKind {
    Returned,
    StoredInField,
    StoredInCollection,
    MovedIntoCall,
    MovedToAnotherLocal,
    CapturedByClosure,
}

impl EscapeKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Returned => "guard_returned",
            Self::StoredInField => "guard_stored_in_field",
            Self::StoredInCollection => "guard_stored_in_collection",
            Self::MovedIntoCall => "guard_moved_into_call",
            Self::MovedToAnotherLocal => "guard_moved_to_another_local",
            Self::CapturedByClosure => "guard_captured_by_closure",
        }
    }
}

/// Why a lock's held state at a call is neither must nor may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HoldUnknown {
    Escape {
        kind: EscapeKind,
        point: ProgramPointId,
    },
    /// The acquire's guard is a temporary. The IR has no statement-end drop
    /// point for temporaries, so its release is not modeled.
    TemporaryGuardReleaseNotModeled,
    /// The owner's storage ends on a control edge the solver does not
    /// attribute to a program point.
    ReleaseOnEdgeNotModeled { point: ProgramPointId },
    /// A release consumes a carrier with multiple reaching acquisitions.
    AmbiguousGuardRelease { point: ProgramPointId },
    /// The owner local was assigned another value while the producer could
    /// not prove it empty, so the old guard may have been dropped there.
    /// The IR carries no exact drop for it.
    OwnerReassigned { point: ProgramPointId },
    /// The guard was explicitly borrowed (`&c` or `&mut c`). The borrow may
    /// replace or move out the guard through any later use of the reference,
    /// and the IR does not say whether it is shared or mutable.
    OwnerBorrowed { point: ProgramPointId },
    /// A carrier of the guard was used in a way the analysis does not model
    /// as keeping the guard: only identity hops, the owner's own release and
    /// dereference use of the guard itself are known.
    CarrierUsedOtherwise {
        use_kind: CarrierUse,
        point: ProgramPointId,
    },
    /// The original structured gap is retained for the consuming diagnostic.
    ControlGap {
        gap: SemanticGapId,
        point: ProgramPointId,
    },
    /// The call's dispatch is refused or open and reports no target, and an
    /// activated model acquires a lock through a member of its shape.
    DispatchUnprovenLockCandidate,
    /// The call's callee is proven but its reviewed lock model is partial or
    /// ambiguous, so the call may or may not acquire.
    LockModelIncomplete,
    /// A heap projection of a modeled lock port cannot be resolved here.
    ProjectedHeapPortNotModeled,
    /// No modeled release mechanism is known for this acquire.
    ReleaseMechanismUnsupported,
    /// The selected poison-recovery callback could not be certified.
    PoisonCallbackUnproven { point: ProgramPointId },
}

/// How a carrier of the guard was used when it was not a modeled use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CarrierUse {
    /// A method call on a guard or its wrapper that is not an identity hop.
    /// Without selected receiver-mode evidence it may consume the guard.
    NonHopReceiver,
    /// A flow out of the carrier that is neither a copy nor a dereference of
    /// the guard.
    UnmodeledFlow,
    /// A copy of the guard with no recorded use, as a pattern match consumes
    /// its scrutinee: the bindings are not linked to it.
    DanglingCopy,
}

impl CarrierUse {
    pub const fn label(self) -> &'static str {
        match self {
            Self::NonHopReceiver => "non_hop_receiver_on_wrapped_guard",
            Self::UnmodeledFlow => "unmodeled_flow",
            Self::DanglingCopy => "copy_without_recorded_use",
        }
    }
}

impl HoldUnknown {
    /// The use kind of a `guard_carrier_used_otherwise` cause.
    pub const fn detail(&self) -> Option<&'static str> {
        match self {
            Self::CarrierUsedOtherwise { use_kind, .. } => Some(use_kind.label()),
            _ => None,
        }
    }

    /// Every cause label, for the row field's value domain.
    pub const LABELS: &'static [&'static str] = &[
        "guard_returned",
        "guard_stored_in_field",
        "guard_stored_in_collection",
        "guard_moved_into_call",
        "guard_moved_to_another_local",
        "guard_captured_by_closure",
        "temporary_guard_release_not_modeled",
        "release_on_edge_not_modeled",
        "ambiguous_guard_release",
        "guard_owner_reassigned",
        "guard_owner_borrowed",
        "guard_carrier_used_otherwise",
        "control_gap",
        "dispatch_unproven_lock_candidate",
        "lock_model_incomplete",
        "projected_heap_port_not_modeled",
        "release_mechanism_unsupported",
        "poison_callback_unproven",
    ];

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Escape { kind, .. } => kind.label(),
            Self::TemporaryGuardReleaseNotModeled => "temporary_guard_release_not_modeled",
            Self::ReleaseOnEdgeNotModeled { .. } => "release_on_edge_not_modeled",
            Self::AmbiguousGuardRelease { .. } => "ambiguous_guard_release",
            Self::OwnerReassigned { .. } => "guard_owner_reassigned",
            Self::OwnerBorrowed { .. } => "guard_owner_borrowed",
            Self::CarrierUsedOtherwise { .. } => "guard_carrier_used_otherwise",
            Self::ControlGap { .. } => "control_gap",
            Self::DispatchUnprovenLockCandidate => "dispatch_unproven_lock_candidate",
            Self::LockModelIncomplete => "lock_model_incomplete",
            Self::ProjectedHeapPortNotModeled => "projected_heap_port_not_modeled",
            Self::ReleaseMechanismUnsupported => "release_mechanism_unsupported",
            Self::PoisonCallbackUnproven { .. } => "poison_callback_unproven",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Hold {
    Must,
    May,
    Unknown(HoldUnknown),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LockHold {
    pub call: CallSiteId,
    pub acquisition: LockAcquisition,
    pub hold: Hold,
    /// Distinct acquisition-specific unknown reasons, in deterministic priority order.
    /// Procedure-wide control gaps are stored once in the solved lockset.
    pub causes: Vec<HoldUnknown>,
}

/// An intrinsic temporary lifetime uncertainty comes first; then retain
/// uncertified poison callbacks and structured control gaps, ambiguous releases
/// and unresolved model/port bindings, and finally guard escapes and uses.
/// Within a class, stable labels and semantic IDs break ties.
/// This ordering does not depend on definition insertion or traversal order.
fn unknown_priority(cause: HoldUnknown) -> (u8, &'static str, usize, usize, &'static str) {
    let (rank, point, gap) = match cause {
        HoldUnknown::TemporaryGuardReleaseNotModeled => (0, None, None),
        HoldUnknown::AmbiguousGuardRelease { point } => (2, Some(point), None),
        HoldUnknown::PoisonCallbackUnproven { point } => (1, Some(point), None),
        HoldUnknown::ControlGap { point, gap } => (1, Some(point), Some(gap)),
        HoldUnknown::ProjectedHeapPortNotModeled => (2, None, None),
        HoldUnknown::ReleaseMechanismUnsupported => (3, None, None),
        HoldUnknown::LockModelIncomplete => (3, None, None),
        HoldUnknown::DispatchUnprovenLockCandidate => (4, None, None),
        HoldUnknown::Escape { point, .. } => (5, Some(point), None),
        HoldUnknown::ReleaseOnEdgeNotModeled { point } => (6, Some(point), None),
        HoldUnknown::OwnerReassigned { point } => (7, Some(point), None),
        HoldUnknown::OwnerBorrowed { point } => (8, Some(point), None),
        HoldUnknown::CarrierUsedOtherwise { point, .. } => (9, Some(point), None),
    };
    (
        rank,
        cause.label(),
        point.map_or(0, |id| id.index()),
        gap.map_or(0, |id| id.index()),
        cause.detail().unwrap_or(""),
    )
}

enum Definition {
    Held,
    Unheld,
    Unknown {
        acquire: usize,
        cause: HoldUnknown,
    },
    /// An unlowered region (not tied to one lock); see `unlowered_region_points`.
    Region,
    GuardReturn,
    ValueEntry,
    ValueWrite {
        source: Option<ValueId>,
        point: ProgramPointId,
    },
    StaticWrite,
    GlobalBindingWrite,
}

/// The points of gaps that mark code the lowering did not express (an unknown
/// macro expansion may do anything, including acquire or release a lock).
pub fn unlowered_region_points(
    semantics: &ProcedureSemantics,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<Vec<ProgramPointId>, CfgAlgorithmError<ProgramPointId>> {
    request.visit_node()?;
    let mut points = Vec::new();
    for gap in semantics.gaps() {
        request.visit_node()?;
        if is_unlowered_region(gap) {
            points.push(gap.point);
        }
    }
    Ok(points)
}

fn is_unlowered_region(gap: &brokk_bifrost_analysis::analyzer::semantic::SemanticGap) -> bool {
    matches!(
        gap.subject,
        SemanticGapSubject::Point | SemanticGapSubject::Procedure
    ) && gap.kind == SemanticGapKind::Unsupported
        && gap.capability == SemanticCapability::NormalControlFlow
}

type BindingSource = Result<Option<(ValueId, ProgramPointId)>, LockIdentityUnknown>;

/// The solved state of one exact immutable procedure. Validate dense IDs
/// against the caller's handle without retaining the artifact backing.
pub struct Lockset {
    owner: ExactProcedureIdentity,
    work: CfgAlgorithmWork,
    acquisitions: Vec<LockAcquisition>,
    definitions: Vec<Definition>,
    held: Vec<usize>,
    unheld: Vec<usize>,
    regions: Vec<HoldUnknown>,
    #[cfg(test)]
    gap_list_builds: usize,
    returned_guards: Vec<(usize, GuardReturnBoundary)>,
    binding_definitions: HashMap<ValueId, Vec<usize>>,
    global_binding_writes: Vec<(usize, ProgramPointId)>,
    raw_binding_writes: HashMap<ValueId, Vec<(usize, ProgramPointId)>>,
    #[cfg(test)]
    grouped_write_entries: usize,
    #[cfg(test)]
    preliminary_solves: usize,
    static_writes: Vec<(
        usize,
        brokk_bifrost_analysis::analyzer::semantic::MemoryLocationId,
        ProgramPointId,
    )>,
    reaching: ReachingSets,
    // The retained IN table is independently charged to the request owner.
    _reaching_charge: brokk_bifrost_core::retention_budget::AllocationCharge,
}

#[derive(Debug)]
pub enum LocksetSolveError {
    Cfg(CfgAlgorithmError<ProgramPointId>),
    MemoryBudget,
}

impl From<CfgAlgorithmError<ProgramPointId>> for LocksetSolveError {
    fn from(error: CfgAlgorithmError<ProgramPointId>) -> Self {
        Self::Cfg(error)
    }
}

impl Lockset {
    fn unknown_binding_write_reaches(
        &self,
        point: ProgramPointId,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<bool, CfgAlgorithmError<ProgramPointId>> {
        for &(definition, write) in &self.global_binding_writes {
            request.visit_node()?;
            if write == point || self.reaching.reaches_in(point.index(), definition) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn binding_source(
        &self,
        value: ValueId,
        point: ProgramPointId,
        unknown: LockIdentityUnknown,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<BindingSource, CfgAlgorithmError<ProgramPointId>> {
        if self.unknown_binding_write_reaches(point, request)? {
            return Ok(Err(unknown));
        }
        if let Some(writes) = self.raw_binding_writes.get(&value) {
            for &(definition, write) in writes {
                request.visit_node()?;
                if write == point || self.reaching.reaches_in(point.index(), definition) {
                    return Ok(Err(unknown));
                }
            }
        }
        let Some(ids) = self.binding_definitions.get(&value) else {
            return Ok(Ok(None));
        };
        let mut selected = None;
        for &id in ids {
            request.visit_node()?;
            // IN does not order events within one point; refuse that case.
            if matches!(self.definitions[id], Definition::ValueWrite { point: write, .. } if write == point)
            {
                return Ok(Err(unknown));
            }
            if self.reaching.reaches_in(point.index(), id) && selected.replace(id).is_some() {
                return Ok(Err(unknown));
            }
        }
        Ok(match selected.map(|id| &self.definitions[id]) {
            Some(Definition::ValueEntry) => Ok(None),
            Some(Definition::ValueWrite {
                source: Some(source),
                point,
            }) => Ok(Some((*source, *point))),
            _ => Err(unknown),
        })
    }
    pub fn solve(
        procedure: &ProcedureHandle,
        acquisitions: &[LockAcquisition],
        returned_guards: &[GuardReturnBoundary],
        hops: &mut dyn ReceiverPayloadHops,
        request: &mut CfgAlgorithmRequest<'_>,
        owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<Self, LocksetSolveError> {
        let started = request.budget.used();
        request.visit_node()?;
        let semantics = procedure.semantics();
        let mut definitions = Vec::new();
        let mut held = Vec::new();
        let mut unheld = Vec::new();
        // (definition, point) generated and killed, collected before the
        // fact table is sized.
        let mut generated = Vec::new();
        let mut killed = Vec::new();
        // Unknown uses are only candidates until the acquisition can reach
        // their event. Binding values may name several guard instances.
        let mut pending_unknown = Vec::new();
        // Success and release are conditional on the origin of the carrier.
        // Group before solving so ordinary unshared carriers need no extra pass.
        let mut carrier_kills: HashMap<(ProgramPointId, ValueId, bool), Vec<(usize, bool)>> =
            HashMap::new();
        let entry = semantics.entry_point();
        for (index, acquisition) in acquisitions.iter().enumerate() {
            request.visit_node()?;
            let acquire_point = semantics
                .call_site(acquisition.call)
                .expect("acquisition names a call site of this procedure")
                .point;
            let held_definition = definitions.len();
            definitions.push(Definition::Held);
            let unheld_definition = definitions.len();
            definitions.push(Definition::Unheld);
            held.push(held_definition);
            unheld.push(unheld_definition);
            generated.push((acquire_point, held_definition));
            if acquisition.may_fail {
                generated.push((acquire_point, unheld_definition));
            } else {
                killed.push((acquire_point, unheld_definition));
            }
            generated.push((entry, unheld_definition));

            let candidate_cause = match acquisition.binding {
                AcquireBinding::Proven if !acquisition.guard_owned => {
                    Some(HoldUnknown::ReleaseMechanismUnsupported)
                }
                AcquireBinding::Proven => None,
                AcquireBinding::DispatchUnprovenCandidate => {
                    Some(HoldUnknown::DispatchUnprovenLockCandidate)
                }
                AcquireBinding::ModelIncomplete => Some(HoldUnknown::LockModelIncomplete),
                AcquireBinding::ProjectedHeapPortNotModeled => {
                    Some(HoldUnknown::ProjectedHeapPortNotModeled)
                }
            };
            // Include every modeled acquisition in carrier uniqueness, even
            // one whose release is unsupported or whose attempt cannot fail.
            let guard = trace_guard(semantics, acquisition, hops, request)?;
            for &(point, carrier, proven) in &guard.success_points {
                request.visit_node()?;
                carrier_kills
                    .entry((point, carrier, false))
                    .or_default()
                    .push((index, proven));
            }
            for &(point, carrier, proven) in &guard.release_points {
                request.visit_node()?;
                carrier_kills
                    .entry((point, carrier, true))
                    .or_default()
                    .push((index, proven));
                if candidate_cause.is_none() {
                    generated.push((point, unheld_definition));
                }
            }
            if let Some(cause) = candidate_cause {
                generated.push((acquire_point, definitions.len()));
                definitions.push(Definition::Unknown {
                    acquire: index,
                    cause,
                });
                continue;
            }
            for cause in guard.unknown {
                request.visit_node()?;
                let point = match cause {
                    HoldUnknown::Escape { point, .. }
                    | HoldUnknown::ReleaseOnEdgeNotModeled { point }
                    | HoldUnknown::AmbiguousGuardRelease { point }
                    | HoldUnknown::OwnerReassigned { point }
                    | HoldUnknown::OwnerBorrowed { point }
                    | HoldUnknown::CarrierUsedOtherwise { point, .. }
                    | HoldUnknown::PoisonCallbackUnproven { point }
                    | HoldUnknown::ControlGap { point, .. } => Some(point),
                    HoldUnknown::TemporaryGuardReleaseNotModeled
                    | HoldUnknown::DispatchUnprovenLockCandidate
                    | HoldUnknown::LockModelIncomplete
                    | HoldUnknown::ProjectedHeapPortNotModeled
                    | HoldUnknown::ReleaseMechanismUnsupported => None,
                };
                let definition = definitions.len();
                if let Some(point) = point {
                    pending_unknown.push((point, definition, index));
                } else {
                    generated.push((acquire_point, definition));
                }
                definitions.push(Definition::Unknown {
                    acquire: index,
                    cause,
                });
            }
        }

        let mut ambiguous_kills = Vec::new();
        for ((point, carrier, release), mut candidates) in carrier_kills {
            charge_sort(candidates.len(), request)?;
            candidates.sort_unstable();
            candidates.dedup();
            if candidates.len() == 1 && candidates[0].1 {
                let index = candidates[0].0;
                let acquisition = &acquisitions[index];
                if acquisition.binding == AcquireBinding::Proven
                    && acquisition.guard_owned
                    && (release || acquisition.may_fail)
                {
                    killed.push((point, if release { held[index] } else { unheld[index] }));
                }
            } else {
                let mut unknowns = Vec::new();
                if release {
                    for &(candidate, _) in &candidates {
                        request.visit_node()?;
                        unknowns.push((candidate, definitions.len()));
                        definitions.push(Definition::Unknown {
                            acquire: candidate,
                            cause: HoldUnknown::AmbiguousGuardRelease { point },
                        });
                    }
                }
                ambiguous_kills.push((point, carrier, release, candidates, unknowns));
            }
        }

        // One definition per unlowered region, for the per-call diagnostic.
        let mut regions = Vec::new();
        for gap in semantics.gaps() {
            request.visit_node()?;
            if is_unlowered_region(gap) {
                regions.push(HoldUnknown::ControlGap {
                    gap: gap.id,
                    point: gap.point,
                });
                generated.push((gap.point, definitions.len()));
                definitions.push(Definition::Region);
            }
        }
        #[cfg(test)]
        let mut gap_list_builds = 0;
        charge_sort(regions.len(), request)?;
        regions.sort_unstable_by_key(|cause| unknown_priority(*cause));
        #[cfg(test)]
        {
            gap_list_builds += 1;
        }

        // Each workspace return is an independent uncertainty, sticky after
        // its call. One definition per call permits deterministic row dedup.
        let mut return_definitions = Vec::new();
        for boundary in returned_guards {
            request.visit_node()?;
            let point = semantics
                .call_site(boundary.call)
                .expect("return boundary names a call in this procedure")
                .point;
            return_definitions.push((definitions.len(), *boundary));
            generated.push((point, definitions.len()));
            definitions.push(Definition::GuardReturn);
        }

        // Every write to a root binding must enter the reaching-definition
        // relation. Only an exact assignment supplies a source identity; any
        // other write is an unknown definition, including language write-backs.
        let mut writes: HashMap<ValueId, Vec<(ProgramPointId, Option<ValueId>)>> = HashMap::new();
        let mut static_writes = Vec::new();
        let mut mutable_addresses = HashMap::new();
        let mut raw_cast_points = HashSet::new();
        let is_binding = |id: ValueId| {
            semantics.value(id).is_some_and(|value| {
                matches!(
                    value.kind,
                    SemanticValueKind::Parameter { .. }
                        | SemanticValueKind::Receiver { .. }
                        | SemanticValueKind::Local
                )
            })
        };
        for point in semantics.points() {
            request.visit_node()?;
            if hops.is_mutable_raw_cast(point.source) {
                raw_cast_points.insert(point.id);
            }
            for event in &point.events {
                request.visit_node()?;
                if let SemanticEffect::Assignment { target, value } = event.effect
                    && is_binding(target)
                {
                    writes
                        .entry(target)
                        .or_default()
                        .push((point.id, Some(value)));
                }
            }
            for (event_index, event) in point.events.iter().enumerate() {
                request.visit_node()?;
                if let SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::AddressOf,
                    target,
                    ..
                } = event.effect
                    && let Some(value) = semantics.value(target)
                {
                    // The AddressOf effect is the authority here: cached values
                    // for an address-producing macro can already have been
                    // created as a Temporary by the enclosing expression.
                    use brokk_bifrost_analysis::analyzer::semantic::ActualBorrowKind;
                    let mutable = match value.actual_borrow {
                        ActualBorrowKind::Mutable => true,
                        ActualBorrowKind::Shared => false,
                        ActualBorrowKind::Raw | ActualBorrowKind::Unknown => {
                            hops.mutable_address_kind(target).unwrap_or(true)
                        }
                    };
                    if mutable {
                        let raw = !matches!(value.actual_borrow, ActualBorrowKind::Mutable);
                        mutable_addresses.insert((point.id, target), raw);
                    }
                }
                let unknown_target = match event.effect {
                    SemanticEffect::ValueFlow {
                        kind,
                        source,
                        target,
                    } if is_binding(target)
                        && !(point.id == entry
                            && matches!(
                                kind,
                                ValueFlowKind::Parameter | ValueFlowKind::Receiver
                            ))
                        && !event_index.checked_sub(1).and_then(|index| point.events.get(index))
                            .is_some_and(|previous| {
                                // Rust's ownership transfer delegates to the shared
                                // assignment+flow emitter (rust-analysis/src/analyzer/
                                // rust/semantic.rs:11358,11431; semantic/src/analyzer/
                                // semantic/lowering.rs:3705). The pair shares its
                                // point, source and evidence and names the same values.
                                previous.source == event.source
                                    && previous.evidence == event.evidence
                                    && matches!(previous.effect,
                                        SemanticEffect::Assignment { target: prior_target, value: prior_source }
                                            if prior_target == target && prior_source == source)
                            }) =>
                    {
                        Some(target)
                    }
                    SemanticEffect::AggregateInitializer { aggregate, .. }
                        if is_binding(aggregate) =>
                    {
                        Some(aggregate)
                    }
                    SemanticEffect::MemoryLoad { result, .. }
                    | SemanticEffect::CallableCreation { result, .. }
                    | SemanticEffect::CallableReference { result, .. }
                    | SemanticEffect::AsyncResume {
                        result: Some(result),
                        ..
                    } if is_binding(result) => Some(result),
                    SemanticEffect::Allocation { allocation } => semantics
                        .allocation(allocation)
                        .map(|allocation| allocation.result)
                        .filter(|result| is_binding(*result)),
                    SemanticEffect::Invoke { call_site } => semantics
                        .call_site(call_site)
                        .and_then(|call| call.result)
                        .filter(|result| is_binding(*result)),
                    SemanticEffect::ValueUse {
                        kind: brokk_bifrost_analysis::analyzer::semantic::ValueUseKind::Unbind,
                        value,
                    } if is_binding(value) => Some(value),
                    SemanticEffect::MemoryStore { location, .. } => semantics
                        .memory_location(location)
                        .and_then(|location| match location.kind {
                            MemoryLocationKind::LexicalCell { binding } if is_binding(binding) => {
                                Some(binding)
                            }
                            _ => None,
                        }),
                    _ => None,
                };
                if let Some(target) = unknown_target {
                    writes.entry(target).or_default().push((point.id, None));
                }
                if let SemanticEffect::MemoryStore {
                    kind: MemoryAccessKind::Static,
                    location,
                    ..
                } = event.effect
                {
                    static_writes.push((definitions.len(), location, point.id));
                    generated.push((point.id, definitions.len()));
                    definitions.push(Definition::StaticWrite);
                }
            }
        }
        // Join the producer's exact address-origin facts to their local
        // binding places. This is one indexed join, not an alias traversal.
        // A mutable address without a usable origin conservatively opens every
        // root from that point rather than guessing which binding it names.
        let mut macro_writes = Vec::new();
        for gap in semantics.gaps() {
            request.visit_node()?;
            if is_unlowered_region(gap) {
                let references = hops.opaque_macro_bindings(gap.source);
                request.visit_pairs(references.len())?;
                macro_writes.extend(references.iter().map(|(_, binding)| (gap.point, *binding)));
            }
        }
        let mut global_binding_writes = Vec::new();
        let mut raw_binding_writes: HashMap<ValueId, Vec<(usize, ProgramPointId)>> = HashMap::new();
        if !mutable_addresses.is_empty() || !macro_writes.is_empty() || !raw_cast_points.is_empty()
        {
            let mut binding_by_place: HashMap<SemanticLocator, Vec<ValueId>> = HashMap::new();
            let mut binding_by_span: HashMap<(usize, usize), Vec<ValueId>> = HashMap::new();
            for value in semantics.values() {
                request.visit_node()?;
                if !is_binding(value.id) {
                    continue;
                }
                let Some(mapping) = semantics.source_mapping(value.source) else {
                    continue;
                };
                let locator = &mapping.locator;
                let span = locator.anchor().span();
                binding_by_span
                    .entry((span.start_byte() as usize, span.end_byte() as usize))
                    .or_default()
                    .push(value.id);
                let place = SemanticLocator::new(
                    locator.mount(),
                    locator.path().clone(),
                    locator.language(),
                    locator.declaration().clone(),
                    brokk_bifrost_analysis::analyzer::semantic::SemanticRole::Value,
                    locator.anchor(),
                );
                binding_by_place.entry(place).or_default().push(value.id);
            }
            let mut seen = HashSet::new();
            let mut unresolved = HashSet::new();
            // A cast may use a reference formed at an earlier point; without
            // alias tracking its root cannot be certified. Keep all roots open.
            let mut global_points = raw_cast_points;
            for alias in semantics.pointer_aliases() {
                request.visit_node()?;
                let key = (alias.point, alias.pointer);
                let Some(&raw) = mutable_addresses.get(&key) else {
                    continue;
                };
                seen.insert(key);
                let origin = semantics.pointer_origins().get(alias.origin.index());
                match origin.map(|origin| &origin.kind) {
                    Some(
                        brokk_bifrost_analysis::analyzer::semantic::PointerOriginKind::StackPlace {
                            place: SemanticPlace::LocalBinding(locator),
                        },
                    ) => {
                        if let Some(bindings) = binding_by_place.get(locator) {
                            request.visit_pairs(bindings.len())?;
                            for &binding in bindings {
                                if raw {
                                    raw_binding_writes
                                        .entry(binding)
                                        .or_default()
                                        .push((definitions.len(), alias.point));
                                    generated.push((alias.point, definitions.len()));
                                    definitions.push(Definition::GlobalBindingWrite);
                                } else {
                                    writes.entry(binding).or_default().push((alias.point, None));
                                }
                            }
                        } else {
                            unresolved.insert(key);
                        }
                    }
                    Some(
                        brokk_bifrost_analysis::analyzer::semantic::PointerOriginKind::StackPlace {
                            place: SemanticPlace::MemoryLocation(location),
                        },
                    ) => {
                        if semantics
                            .memory_location(*location)
                            .is_some_and(|location| {
                                matches!(location.kind, MemoryLocationKind::Static { .. })
                            })
                        {
                            static_writes.push((definitions.len(), *location, alias.point));
                            generated.push((alias.point, definitions.len()));
                            definitions.push(Definition::StaticWrite);
                        }
                    }
                    Some(
                        brokk_bifrost_analysis::analyzer::semantic::PointerOriginKind::Allocation {
                            ..
                        },
                    ) => {}
                    None => {
                        unresolved.insert(key);
                    }
                }
            }
            for &(point, pointer) in mutable_addresses.keys() {
                request.visit_node()?;
                if !seen.contains(&(point, pointer)) || unresolved.contains(&(point, pointer)) {
                    global_points.insert(point);
                }
            }
            // Opaque macro token operands are selected by the existing Rust
            // lexical binder. No token is evaluated or parsed as source text.
            for (point, binding_span) in macro_writes {
                request.visit_node()?;
                if let Some(bindings) = binding_span.and_then(|span| binding_by_span.get(&span)) {
                    request.visit_pairs(bindings.len())?;
                    for &binding in bindings {
                        // An opaque expansion may expose a raw pointer, whose
                        // later writes are not bounded by a Rust borrow.
                        raw_binding_writes
                            .entry(binding)
                            .or_default()
                            .push((definitions.len(), point));
                        generated.push((point, definitions.len()));
                        definitions.push(Definition::GlobalBindingWrite);
                    }
                } else {
                    global_points.insert(point);
                }
            }
            let mut global_points: Vec<_> = global_points.into_iter().collect();
            charge_sort(global_points.len(), request)?;
            global_points.sort_by_key(|point| point.index());
            for point in global_points {
                request.visit_node()?;
                global_binding_writes.push((definitions.len(), point));
                generated.push((point, definitions.len()));
                definitions.push(Definition::GlobalBindingWrite);
            }
        }
        let mut binding_definitions = HashMap::new();
        for value in semantics.values() {
            request.visit_node()?;
            let Some(assignments) = writes.get(&value.id) else {
                continue;
            };
            if matches!(value.kind, SemanticValueKind::Local)
                && assignments.len() == 1
                && assignments[0].1.is_some()
            {
                continue;
            }
            let mut ids = Vec::with_capacity(assignments.len() + 1);
            if !matches!(value.kind, SemanticValueKind::Local) {
                ids.push(definitions.len());
                definitions.push(Definition::ValueEntry);
                generated.push((entry, ids[0]));
            }
            for &(point, source) in assignments {
                request.visit_node()?;
                ids.push(definitions.len());
                definitions.push(Definition::ValueWrite { source, point });
                generated.push((point, *ids.last().expect("just added")));
            }
            binding_definitions.insert(value.id, ids);
        }

        // Precharge the dense gen/kill and reaching relations before their
        // allocations. The existing CFG ledger covers all preparation too.
        let nodes = semantics.points().len();
        let words_per_node = definitions
            .len()
            .checked_add(63)
            .ok_or(LocksetSolveError::MemoryBudget)?
            / 64;
        let table_bytes = nodes
            .checked_mul(words_per_node)
            .and_then(|words| words.checked_mul(std::mem::size_of::<u64>()))
            .ok_or(LocksetSolveError::MemoryBudget)?;
        let table_charge = brokk_bifrost_core::allocation_size::allocation_size(table_bytes);
        let scratch_bytes = words_per_node
            .checked_mul(std::mem::size_of::<u64>())
            .ok_or(LocksetSolveError::MemoryBudget)?;
        let scratch_charge = brokk_bifrost_core::allocation_size::allocation_size(scratch_bytes);
        let temporary_bytes = table_charge
            .checked_mul(3)
            .and_then(|bytes| {
                scratch_charge
                    .checked_mul(2)
                    .and_then(|scratch| bytes.checked_add(scratch))
            })
            .ok_or(LocksetSolveError::MemoryBudget)?;
        let reaching_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(owner, table_charge);
        if reaching_charge.resident_refused() {
            return Err(LocksetSolveError::MemoryBudget);
        }
        let temporary_charge =
            brokk_bifrost_core::retention_budget::AllocationCharge::acquire(owner, temporary_bytes);
        if temporary_charge.resident_refused() {
            return Err(LocksetSolveError::MemoryBudget);
        }
        let relation_cells = nodes.saturating_mul(definitions.len());
        request.visit_pairs(relation_cells.saturating_mul(4))?;
        let mut facts = GenKillFacts::new(semantics.points().len(), definitions.len());
        for (point, definition) in generated {
            request.visit_node()?;
            facts.record_generated(point.index(), definition);
        }
        for (point, definition) in killed {
            request.visit_node()?;
            facts.record_killed(point.index(), definition);
        }
        // Binding kills are grouped by their root. Write them directly into
        // the precharged dense table; never allocate the quadratic pair list.
        const CANCELLATION_POLL_INTERVAL: usize = 4096;
        let mut until_poll = CANCELLATION_POLL_INTERVAL;
        for (binding, assignments) in &writes {
            let Some(ids) = binding_definitions.get(binding) else {
                continue;
            };
            request.visit_pairs(ids.len().saturating_mul(assignments.len()))?;
            for &(point, _) in assignments {
                for &id in ids {
                    facts.record_killed(point.index(), id);
                    until_poll -= 1;
                    if until_poll == 0 {
                        // The pair work was charged up front; this only polls
                        // the existing request token without charging it again.
                        request.visit_pairs(0)?;
                        until_poll = CANCELLATION_POLL_INTERVAL;
                    }
                }
            }
        }
        // The same precharged dense reservation is reused: the preliminary IN
        // table is dropped before the final solve and each pass is cancellable.
        #[cfg(test)]
        let mut preliminary_solves = 0;
        #[cfg(test)]
        if !ambiguous_kills.is_empty() {
            preliminary_solves += 1;
        }
        let origins = reaching_definitions(semantics, entry, &facts, request)?;
        let mut refined_kills = false;
        let mut activated_unknown = false;
        for (point, carrier, release, candidates, unknowns) in &ambiguous_kills {
            request.visit_node()?;
            let mut unique = None;
            let mut other_origin = false;
            for &(candidate, proven) in candidates {
                request.visit_node()?;
                if !origins.reaches_in(point.index(), held[candidate]) {
                    continue;
                }
                // If the carrier is a binding, require evidence that one of
                // its definitions reaches the point. Count every acquisition
                // whose Held definition reaches: we do not retain a separate
                // per-acquisition carrier-provenance relation.
                request.visit_pairs(binding_definitions.get(carrier).map_or(0, Vec::len))?;
                let possible = binding_definitions
                    .get(carrier)
                    .is_none_or(|ids| ids.iter().any(|&id| origins.reaches_in(point.index(), id)));
                if possible && unique.replace(candidate).is_some() {
                    unique = None;
                    other_origin = true;
                    break;
                }
                if possible && !proven {
                    other_origin = true;
                }
            }
            if let Some(candidate) = unique.filter(|_| !other_origin) {
                let acquisition = &acquisitions[candidate];
                if acquisition.binding == AcquireBinding::Proven
                    && acquisition.guard_owned
                    && (*release || acquisition.may_fail)
                {
                    facts.record_killed(
                        point.index(),
                        if *release {
                            held[candidate]
                        } else {
                            unheld[candidate]
                        },
                    );
                    refined_kills = true;
                }
            } else if *release {
                // A joined drop may release any one reaching origin. None of
                // them has a positive held-or-released proof afterwards.
                for &(candidate, definition) in unknowns {
                    request.visit_node()?;
                    if origins.reaches_in(point.index(), held[candidate]) {
                        facts.record_generated(point.index(), definition);
                        activated_unknown = true;
                    }
                }
            }
        }
        for (point, definition, acquire) in pending_unknown {
            request.visit_node()?;
            if origins.reaches_in(point.index(), held[acquire]) {
                facts.record_generated(point.index(), definition);
                activated_unknown = true;
            }
        }
        let reaching = if activated_unknown || refined_kills {
            // Only the final IN relation is retained. Activated escape facts
            // survive cleanup and later instances of the same acquisition.
            drop(origins);
            request.visit_pairs(relation_cells.saturating_mul(2))?;
            reaching_definitions(semantics, entry, &facts, request)?
        } else {
            origins
        };
        drop(facts);
        drop(temporary_charge);
        Ok(Self {
            owner: procedure.exact_identity(),
            work: request.budget.used().saturating_sub(started),
            acquisitions: acquisitions.to_vec(),
            definitions,
            held,
            unheld,
            regions,
            #[cfg(test)]
            gap_list_builds,
            returned_guards: return_definitions,
            binding_definitions,
            global_binding_writes,
            raw_binding_writes,
            #[cfg(test)]
            grouped_write_entries: writes.values().map(Vec::len).sum(),
            #[cfg(test)]
            preliminary_solves,
            static_writes,
            reaching,
            _reaching_charge: reaching_charge,
        })
    }

    /// The locks held when `call` starts, one row per acquisition that can
    /// reach it. An acquisition whose guard escaped or is a temporary answers
    /// unknown with its cause.
    pub fn held_at(
        &self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<Vec<LockHold>, CfgAlgorithmError<ProgramPointId>> {
        assert_eq!(
            self.owner,
            procedure.exact_identity(),
            "lockset belongs to another procedure materialization"
        );
        request.visit_node()?;
        let point = procedure
            .semantics()
            .call_site(call)
            .expect("call site of this procedure")
            .point
            .index();
        let mut unknown = vec![Vec::new(); self.acquisitions.len()];
        // Missing normal-control paths can affect any row, even when the gap
        // is terminal. The solve already sorted these causes once.
        // Check each definition's membership once for this selected call. The
        // Collect every reaching cause before applying the documented priority.
        // Origin-activated uncertainty survives local cleanup/reacquisition.
        for definition in 0..self.definitions.len() {
            request.visit_node()?;
            if !self.reaching.reaches_in(point, definition) {
                continue;
            }
            if let Definition::Unknown { acquire, cause } = self.definitions[definition] {
                unknown[acquire].push(cause);
            }
        }
        let mut rows = Vec::new();
        for (index, (acquisition, mut causes)) in self.acquisitions.iter().zip(unknown).enumerate()
        {
            request.visit_node()?;
            if causes.is_empty() && !self.reaching.reaches_in(point, self.held[index]) {
                continue;
            }
            charge_sort(causes.len(), request)?;
            causes.sort_unstable_by_key(|cause| unknown_priority(*cause));
            causes.dedup();
            let hold = if let Some(cause) = self
                .regions
                .first()
                .copied()
                .or_else(|| causes.first().copied())
            {
                Hold::Unknown(cause)
            } else if !self.reaching.reaches_in(point, self.held[index]) {
                continue;
            } else if self.reaching.reaches_in(point, self.unheld[index]) {
                Hold::May
            } else {
                Hold::Must
            };
            rows.push(LockHold {
                call,
                acquisition: *acquisition,
                hold,
                causes,
            });
        }
        Ok(rows)
    }

    /// Structured control gaps whose missing paths can affect the procedure.
    pub fn unlowered_regions_before<'a>(
        &'a self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<&'a [HoldUnknown], CfgAlgorithmError<ProgramPointId>> {
        assert_eq!(
            self.owner,
            procedure.exact_identity(),
            "lockset belongs to another procedure materialization"
        );
        request.visit_node()?;
        procedure
            .semantics()
            .call_site(call)
            .expect("call site of this procedure");
        Ok(&self.regions)
    }

    /// Guard-return boundaries on a control-flow path before the selected call.
    pub fn returned_guards_before(
        &self,
        procedure: &ProcedureHandle,
        call: CallSiteId,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<Vec<GuardReturnBoundary>, CfgAlgorithmError<ProgramPointId>> {
        assert_eq!(
            self.owner,
            procedure.exact_identity(),
            "lockset belongs to another procedure materialization"
        );
        request.visit_node()?;
        let point = procedure
            .semantics()
            .call_site(call)
            .expect("call site of this procedure")
            .point
            .index();
        let mut returned = Vec::new();
        for (definition, boundary) in &self.returned_guards {
            request.visit_node()?;
            if self.reaching.reaches_in(point, *definition) {
                returned.push(*boundary);
            }
        }
        Ok(returned)
    }

    pub fn work(
        &self,
    ) -> brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::CfgAlgorithmWork {
        self.work
    }

    /// Owned solver storage, excluding inline fields and any artifact backing.
    pub fn allocated_heap_bytes(&self) -> usize {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.vec(&self.acquisitions);
        heap.vec(&self.definitions);
        heap.vec(&self.global_binding_writes);
        heap.map(&self.raw_binding_writes);
        for writes in self.raw_binding_writes.values() {
            heap.vec(writes);
        }
        heap.vec(&self.held);
        heap.vec(&self.unheld);
        heap.vec(&self.regions);
        heap.vec(&self.returned_guards);
        heap.map(&self.binding_definitions);
        for ids in self.binding_definitions.values() {
            heap.vec(ids);
        }
        heap.vec(&self.static_writes);
        // The IN table has its own allocation charge, held by this value.
        heap.total()
    }
}

fn charge_sort(
    len: usize,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<(), CfgAlgorithmError<ProgramPointId>> {
    request.visit_pairs(len.saturating_mul(len.max(1).ilog2() as usize + 1))
}

struct TracedGuard {
    success_points: Vec<(ProgramPointId, ValueId, bool)>,
    release_points: Vec<(ProgramPointId, ValueId, bool)>,
    unknown: Vec<HoldUnknown>,
    #[cfg(test)]
    nonlocal_transfer_count: usize,
}

/// Follow the acquire's result through exact identity hops to its let-bound
/// owner local, then collect that owner's release points and every way the
/// guard can leave the owner.
fn trace_guard(
    semantics: &ProcedureSemantics,
    acquisition: &LockAcquisition,
    hops: &mut dyn ReceiverPayloadHops,
    request: &mut CfgAlgorithmRequest<'_>,
) -> Result<TracedGuard, CfgAlgorithmError<ProgramPointId>> {
    request.visit_node()?;
    let acquire = semantics
        .call_site(acquisition.call)
        .expect("acquisition names a call site of this procedure");
    let Some(result) = acquire.result else {
        return Ok(TracedGuard {
            success_points: Vec::new(),
            release_points: Vec::new(),
            unknown: vec![HoldUnknown::TemporaryGuardReleaseNotModeled],
            #[cfg(test)]
            nonlocal_transfer_count: 0,
        });
    };

    let mut events = Vec::new();
    for point in semantics.points() {
        request.visit_node()?;
        for event in &point.events {
            request.visit_node()?;
            events.push((point.id, &event.effect));
        }
    }
    let is_local = |value: ValueId| {
        semantics
            .value(value)
            .is_some_and(|v| v.kind == SemanticValueKind::Local)
    };

    // Phase A: the values that hold the guard object, which of them are the
    // guard itself (past an identity hop) rather than the `Result` or
    // `Option` that wraps it, and the owner local.
    let mut carriers: HashSet<ValueId> = HashSet::from([result]);
    let mut unwrapped: HashSet<ValueId> = HashSet::new();
    let mut owner_derived: HashSet<ValueId> = HashSet::new();
    let mut owners: Vec<ValueId> = Vec::new();
    let mut escapes: Vec<(ProgramPointId, EscapeKind)> = Vec::new();
    let mut nonlocal_transfers = HashSet::new();
    let mut hop_calls: HashMap<CallSiteId, GuardPayloadHop> = HashMap::new();
    let mut unproven_callbacks = HashSet::new();
    let mut success_points = HashSet::new();
    let mut defined_at: HashMap<ValueId, ProgramPointId> = HashMap::new();
    let mut changed = true;
    while changed {
        request.visit_node()?;
        changed = false;
        for (point, effect) in &events {
            request.visit_node()?;
            match effect {
                SemanticEffect::Assignment { target, value }
                | SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Local | ValueFlowKind::Transfer(_),
                    source: value,
                    target,
                } if carriers.contains(value) => {
                    if !is_local(*target) {
                        nonlocal_transfers.insert((*value, *target, *point));
                    }
                    let success = hops.is_error_propagation_payload(*target);
                    if success {
                        success_points.insert((*point, *value));
                    }
                    if carriers.insert(*target) {
                        changed = true;
                        defined_at.insert(*target, *point);
                        if unwrapped.contains(value) || success {
                            unwrapped.insert(*target);
                        }
                        if owner_derived.contains(value) {
                            owner_derived.insert(*target);
                            if is_local(*target) {
                                escapes.push((*point, EscapeKind::MovedToAnotherLocal));
                            }
                        } else if is_local(*target) {
                            if owners.is_empty() {
                                owners.push(*target);
                                owner_derived.insert(*target);
                            } else {
                                escapes.push((*point, EscapeKind::MovedToAnotherLocal));
                            }
                        }
                    } else if unwrapped.contains(value) && unwrapped.insert(*target) {
                        changed = true;
                    }
                }
                SemanticEffect::Invoke { call_site } => {
                    let call = semantics
                        .call_site(*call_site)
                        .expect("invoke names a call site");
                    if let (Some(receiver), Some(output)) = (call.receiver, call.result)
                        && carriers.contains(&receiver)
                    {
                        let hop = if let Some(hop) = hop_calls.get(call_site) {
                            *hop
                        } else {
                            let hop = hops.receiver_payload_hop(call, request)?;
                            hop_calls.insert(*call_site, hop);
                            hop
                        };
                        if hop == GuardPayloadHop::Identity {
                            success_points.insert((*point, receiver));
                        }
                        if hop == GuardPayloadHop::PoisonCallbackUnproven {
                            unproven_callbacks.insert(*point);
                        }
                        if hop != GuardPayloadHop::Other && carriers.insert(output) {
                            unwrapped.insert(output);
                            defined_at.insert(output, *point);
                            if owner_derived.contains(&receiver) {
                                owner_derived.insert(output);
                            }
                            changed = true;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // The producer registered the owner's place when it scoped the binding;
    // reading it from the cleanup chains avoids rebuilding a place identity.
    // A let-bound local is the owner when there is one. Otherwise any carrier
    // the producer scoped as an owner is consumed the same way, which is how
    // temporary guards become exact once the lowering registers their drops.
    let chains = semantics.cleanup_chains();
    let mut scoped = owners.clone();
    if scoped.is_empty() {
        for value in &carriers {
            request.visit_node()?;
            scoped.push(*value);
        }
        charge_sort(scoped.len(), request)?;
        scoped.sort_by_key(|value| value.index());
    }
    let mut owner_place: Option<(SemanticPlace, ValueId)> = None;
    'owner: for value in scoped {
        request.visit_node()?;
        for anchor in chains.anchors() {
            request.visit_node()?;
            for entry in chains.owners(anchor.segment) {
                request.visit_node()?;
                if entry.value == value {
                    owner_place = Some((entry.place.clone(), value));
                    break 'owner;
                }
            }
        }
    }
    let mut release_points = Vec::new();
    let mut explicit_drops = HashSet::new();
    if let Some((place, owner)) = &owner_place {
        for drop in semantics.logical_drops() {
            request.visit_node()?;
            if drop.place == place {
                explicit_drops.insert(drop.point);
                release_points.push((drop.point, *owner));
            }
        }
    }

    // Any nonlocal destination may outlive the tracked local guard owner.
    // Two transient values have positive proof: a certified `?` success
    // payload, and the exact argument consumed by the owner's recorded drop.
    let mut drop_arguments = HashSet::new();
    for call in semantics.call_sites() {
        request.visit_node()?;
        if explicit_drops.contains(&call.point) {
            for argument in &call.arguments {
                request.visit_node()?;
                drop_arguments.insert(argument.value);
            }
        }
    }
    #[cfg(test)]
    let nonlocal_transfer_count = nonlocal_transfers.len();
    for (_, target, point) in nonlocal_transfers {
        request.visit_node()?;
        let temporary = semantics
            .value(target)
            .is_some_and(|value| matches!(value.kind, SemanticValueKind::Temporary));
        let success = hops.is_error_propagation_payload(target);
        if !temporary || (!success && !drop_arguments.contains(&target)) {
            escapes.push((point, EscapeKind::MovedToAnotherLocal));
        }
    }

    // Phase B, a whitelist. A carrier of the guard may be used only as the
    // receiver of an identity hop, by the owner's own release, and as a plain
    // dereference of the guard itself. A non-hop receiver may consume self;
    // without selected receiver-mode proof it makes the lock unknown.
    let mut used: HashSet<ValueId> = HashSet::new();
    let mut unknown: Vec<HoldUnknown> = Vec::new();
    unknown.extend(
        unproven_callbacks
            .into_iter()
            .map(|point| HoldUnknown::PoisonCallbackUnproven { point }),
    );
    let mut other = |point: ProgramPointId, use_kind: CarrierUse| {
        unknown.push(HoldUnknown::CarrierUsedOtherwise { use_kind, point });
    };
    for (point, effect) in &events {
        request.visit_node()?;
        match effect {
            SemanticEffect::Invoke { call_site } => {
                let call = semantics
                    .call_site(*call_site)
                    .expect("invoke names a call site");
                used.extend(call.receiver);
                let mut carrier_argument = false;
                for argument in &call.arguments {
                    request.visit_node()?;
                    used.insert(argument.value);
                    carrier_argument |= carriers.contains(&argument.value);
                }
                if carrier_argument && !explicit_drops.contains(point) {
                    escapes.push((*point, EscapeKind::MovedIntoCall));
                }
                if let Some(receiver) = call.receiver
                    && carriers.contains(&receiver)
                    && hop_calls
                        .get(call_site)
                        .copied()
                        .unwrap_or(GuardPayloadHop::Other)
                        == GuardPayloadHop::Other
                {
                    other(*point, CarrierUse::NonHopReceiver);
                }
            }
            SemanticEffect::MemoryStore { kind, value, .. } => {
                used.insert(*value);
                if carriers.contains(value) {
                    escapes.push((
                        *point,
                        match kind {
                            MemoryAccessKind::Field => EscapeKind::StoredInField,
                            _ => EscapeKind::StoredInCollection,
                        },
                    ));
                }
            }
            SemanticEffect::ProcedureReturn { value: Some(value) } => {
                used.insert(*value);
                if carriers.contains(value) {
                    escapes.push((*point, EscapeKind::Returned));
                }
            }
            SemanticEffect::Assignment { value, .. } => {
                used.insert(*value);
            }
            SemanticEffect::ValueFlow { kind, source, .. } => {
                used.insert(*source);
                if !carriers.contains(source) {
                    continue;
                }
                match kind {
                    ValueFlowKind::Local | ValueFlowKind::Transfer(_) => {}
                    ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. } => {
                        escapes.push((*point, EscapeKind::Returned));
                    }
                    // Handled below as a borrow of the owner.
                    ValueFlowKind::AddressOf => {}
                    // A dereference read or write of the guard itself.
                    ValueFlowKind::LanguageDefined if unwrapped.contains(source) => {}
                    _ => other(*point, CarrierUse::UnmodeledFlow),
                }
            }
            _ => {}
        }
    }
    for location in semantics.memory_locations() {
        request.visit_node()?;
        match location.kind {
            MemoryLocationKind::Field { base, .. } | MemoryLocationKind::Property { base, .. } => {
                used.insert(base);
            }
            MemoryLocationKind::Index { base, index, .. } => {
                used.insert(base);
                used.extend(index);
            }
            MemoryLocationKind::Dereference { address } => {
                used.insert(address);
            }
            _ => {}
        }
    }
    for capture in semantics.captures() {
        request.visit_node()?;
        let captured =
            match capture.captured {
                CaptureSource::Value(value) => {
                    used.insert(value);
                    carriers.contains(&value)
                }
                CaptureSource::Location(location) => semantics
                    .memory_location(location)
                    .is_some_and(|location| match location.kind {
                        MemoryLocationKind::LexicalCell { binding } => carriers.contains(&binding),
                        _ => false,
                    }),
            };
        if captured {
            escapes.push((capture.point, EscapeKind::CapturedByClosure));
        }
    }
    // A temporary copy of the guard that nothing reads: the lowering has
    // consumed it without linking its result (a pattern match binds through
    // a gap, not a flow).
    let mut dangling = Vec::new();
    for value in &carriers {
        request.visit_node()?;
        if !is_local(*value)
            && *value != result
            && !used.contains(value)
            && let Some(point) = defined_at.get(value)
        {
            dangling.push(*point);
        }
    }
    charge_sort(dangling.len(), request)?;
    dangling.sort_by_key(|point| point.index());
    dangling.dedup();
    for point in dangling {
        request.visit_node()?;
        other(point, CarrierUse::DanglingCopy);
    }
    // A value-specific gap can affect this carrier. Procedure-wide normal
    // control gaps are stored once in `regions` and applied to all rows.
    let mut relevant_gaps = Vec::new();
    for gap in semantics.gaps() {
        request.visit_node()?;
        let covers = match gap.subject {
            SemanticGapSubject::Value(value) => {
                carriers.contains(&value)
                    && gap.kind == SemanticGapKind::Unsupported
                    && matches!(
                        gap.capability,
                        SemanticCapability::Values | SemanticCapability::Assignments
                    )
            }
            _ => false,
        };
        if covers {
            relevant_gaps.push((gap.id, gap.point));
        }
    }
    for (gap, point) in relevant_gaps {
        unknown.push(HoldUnknown::ControlGap { gap, point });
    }
    charge_sort(escapes.len(), request)?;
    escapes.sort_by_key(|(point, kind)| (point.index(), *kind as u8));
    escapes.dedup();
    for (point, kind) in escapes {
        request.visit_node()?;
        unknown.push(HoldUnknown::Escape { kind, point });
    }
    if let Some(owner) = owners.first() {
        // An explicit borrow of the guard (`&c`, `&mut c`) may replace it
        // through any copy, join, pattern binding or call the borrow reaches.
        // The IR's Address carries neither mutability nor flow precision, so
        // the borrow itself ends the proof. Receiver uses are checked above;
        // a dereference such as `*c += 1` leaves no address-of and does not
        // borrow the guard owner.
        let mut borrowed = Vec::new();
        for (point, effect) in &events {
            request.visit_node()?;
            if matches!(effect, SemanticEffect::ValueFlow {
                kind: ValueFlowKind::AddressOf, source, ..
            } if carriers.contains(source))
            {
                borrowed.push(*point);
            }
        }
        charge_sort(borrowed.len(), request)?;
        borrowed.sort_by_key(|point| point.index());
        borrowed.dedup();
        for point in borrowed {
            request.visit_node()?;
            unknown.push(HoldUnknown::OwnerBorrowed { point });
        }
        // Assigning another value to the owner drops the guard it holds. The
        // IR has an exact drop there only when the producer proved the owner
        // empty; otherwise it leaves an implicit-drop gap at the assignment's
        // point, and the old guard's release is unknown from that point.
        for (point, effect) in &events {
            request.visit_node()?;
            let SemanticEffect::Assignment { target, value } = effect else {
                continue;
            };
            if target == owner && !carriers.contains(value) {
                let row = semantics.point(*point).expect("effect point exists");
                for event in &row.events {
                    request.visit_node()?;
                    if matches!(event.effect, SemanticEffect::Gap { gap }
                        if semantics.gap(gap).is_some_and(|gap| gap.is_implicit_drop_omission()))
                    {
                        unknown.push(HoldUnknown::OwnerReassigned { point: *point });
                        break;
                    }
                }
            }
        }
    }
    match &owner_place {
        // Event candidates may later be filtered as preceding this acquire.
        // None of them proves an owned release for an unscoped guard.
        None => unknown.push(HoldUnknown::TemporaryGuardReleaseNotModeled),
        Some((place, owner)) => {
            for end in semantics.logical_scope_ends() {
                request.visit_node()?;
                if end.place != place {
                    continue;
                }
                match end.at {
                    ScopeEndAt::Point(point) => release_points.push((point, *owner)),
                    ScopeEndAt::Edge { source_point, .. } => {
                        unknown.push(HoldUnknown::ReleaseOnEdgeNotModeled {
                            point: source_point,
                        });
                    }
                }
            }
        }
    }
    // A carrier proves this acquisition only if every possible definition is
    // fed by its certified carrier graph. This deliberately considers even
    // unreachable competing definitions; uncertainty only removes kills.
    let mut assignment_flows = HashSet::new();
    for point in semantics.points() {
        request.visit_node()?;
        for pair in point.events.windows(2) {
            request.visit_node()?;
            if pair[0].source == pair[1].source
                && pair[0].evidence == pair[1].evidence
                && let SemanticEffect::Assignment { target, value } = pair[0].effect
                && matches!(pair[1].effect, SemanticEffect::ValueFlow { target: t, source: s, .. } if t == target && s == value)
            {
                assignment_flows.insert((point.id, target, value));
            }
        }
    }
    let mut unproven = HashSet::new();
    for &value in &carriers {
        request.visit_node()?;
        if semantics.value(value).is_some_and(|v| {
            matches!(
                v.kind,
                SemanticValueKind::Parameter { .. } | SemanticValueKind::Receiver { .. }
            )
        }) {
            unproven.insert(value);
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for (point, effect) in &events {
            request.visit_node()?;
            let unknown_target = match effect {
                SemanticEffect::Assignment { target, value }
                    if carriers.contains(target)
                        && (*target != result || *point != acquire.point)
                        && (!carriers.contains(value) || unproven.contains(value)) =>
                {
                    Some(*target)
                }
                SemanticEffect::ValueFlow {
                    kind,
                    target,
                    source: value,
                } if carriers.contains(target)
                    && (*target != result || *point != acquire.point)
                    && (!carriers.contains(value)
                        || unproven.contains(value)
                        || (!matches!(
                            kind,
                            ValueFlowKind::Local | ValueFlowKind::Transfer(_)
                        ) && !assignment_flows.contains(&(*point, *target, *value)))) =>
                {
                    Some(*target)
                }
                SemanticEffect::AggregateInitializer { aggregate, .. }
                    if carriers.contains(aggregate) =>
                {
                    Some(*aggregate)
                }
                SemanticEffect::MemoryLoad { result, .. }
                | SemanticEffect::CallableCreation { result, .. }
                | SemanticEffect::CallableReference { result, .. }
                | SemanticEffect::AsyncResume {
                    result: Some(result),
                    ..
                } if carriers.contains(result) => Some(*result),
                SemanticEffect::Allocation { allocation } => semantics
                    .allocation(*allocation)
                    .map(|a| a.result)
                    .filter(|v| carriers.contains(v)),
                SemanticEffect::Invoke { call_site } => {
                    let call = semantics
                        .call_site(*call_site)
                        .expect("invoke names a call site");
                    call.result
                        .filter(|output| {
                            (*output != result || *point != acquire.point)
                                && carriers.contains(output)
                        })
                        .filter(|_| {
                            hop_calls.get(call_site) != Some(&GuardPayloadHop::Identity)
                                || call
                                    .receiver
                                    .is_none_or(|receiver| unproven.contains(&receiver))
                        })
                }
                SemanticEffect::ValueUse {
                    kind: brokk_bifrost_analysis::analyzer::semantic::ValueUseKind::Unbind,
                    value,
                } if carriers.contains(value) => Some(*value),
                SemanticEffect::MemoryStore { location, .. } => semantics
                    .memory_location(*location)
                    .and_then(|location| match location.kind {
                        MemoryLocationKind::LexicalCell { binding }
                            if carriers.contains(&binding) =>
                        {
                            Some(binding)
                        }
                        _ => None,
                    }),
                _ => None,
            };
            if let Some(target) = unknown_target {
                changed |= unproven.insert(target);
            }
        }
    }
    charge_sort(release_points.len(), request)?;
    release_points.sort_by_key(|(point, carrier)| (point.index(), carrier.index()));
    release_points.dedup();
    request.visit_node()?;
    let mut success_points: Vec<_> = success_points.into_iter().collect();
    charge_sort(success_points.len(), request)?;
    success_points.sort_by_key(|(point, carrier)| (point.index(), carrier.index()));
    Ok(TracedGuard {
        success_points: success_points
            .into_iter()
            .map(|(point, carrier)| (point, carrier, !unproven.contains(&carrier)))
            .collect(),
        release_points: release_points
            .into_iter()
            .map(|(point, carrier)| (point, carrier, !unproven.contains(&carrier)))
            .collect(),
        unknown,
        #[cfg(test)]
        nonlocal_transfer_count,
    })
}

/// The root a lock path starts from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LockRoot {
    /// The procedure's receiver (`self`), as the receiver value.
    Receiver(ValueId),
    Parameter {
        /// The parameter value, whose source mapping is the parameter node.
        value: ValueId,
        ordinal: u32,
        name: Option<Box<str>>,
    },
    /// A let-bound local that has one definition. The value id is the
    /// binding site, so shadowed locals of one name are distinct roots.
    Local(ValueId),
    /// A static item.
    Static(SemanticLocator),
}

/// A lock named by a root and field selectors from `MemoryLoad(Field)` chains.
///
/// A path DESCRIBES how the lock is reached. Equal paths do not prove the same
/// lock: one binding site can name different objects across loop iterations,
/// and different roots may alias one object. Deciding sameness or distinctness
/// is the consumer's job.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LockPath {
    pub root: LockRoot,
    /// Outermost selector first: `self.a.b` is `[a, b]`.
    pub fields: Vec<SemanticLocator>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LockIdentityUnknown {
    /// The lock value is a call result, for example an `Arc` clone.
    CallResult(CallSiteId),
    /// The value has more than one definition or none.
    NotSingleDefinition,
    /// The path goes through an index, a dereference or a property.
    UnsupportedProjection,
    /// A parameter or receiver has competing or unprovable reaching writes.
    ParameterReassigned,
    /// A local has competing or unprovable reaching writes.
    LocalReassigned,
    /// A static slot can have been overwritten before the acquisition.
    StaticReassigned,
}

#[derive(Clone, Copy)]
enum PathDefinition {
    Load(
        brokk_bifrost_analysis::analyzer::semantic::MemoryLocationId,
        ProgramPointId,
    ),
    Copy(ValueId, ProgramPointId),
    Call(CallSiteId),
}

/// The definitions of one procedure's values, built once so that many lock
/// values of the procedure share one scan.
pub struct LockPathIndex {
    definitions: HashMap<ValueId, Vec<PathDefinition>>,
}

impl LockPathIndex {
    pub fn new(
        semantics: &ProcedureSemantics,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<Self, CfgAlgorithmError<ProgramPointId>> {
        request.visit_node()?;
        let mut definitions: HashMap<ValueId, Vec<PathDefinition>> = HashMap::new();
        for point in semantics.points() {
            request.visit_node()?;
            for event in &point.events {
                request.visit_node()?;
                match &event.effect {
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Field | MemoryAccessKind::Static,
                        location,
                        result,
                    } => definitions
                        .entry(*result)
                        .or_default()
                        .push(PathDefinition::Load(*location, point.id)),
                    SemanticEffect::Assignment { target, value } => definitions
                        .entry(*target)
                        .or_default()
                        .push(PathDefinition::Copy(*value, point.id)),
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Local
                            | ValueFlowKind::Receiver
                            | ValueFlowKind::Parameter
                            | ValueFlowKind::AddressOf,
                        source,
                        target,
                    } => definitions
                        .entry(*target)
                        .or_default()
                        .push(PathDefinition::Copy(*source, point.id)),
                    SemanticEffect::Invoke { call_site } => {
                        if let Some(result) = semantics.call_site(*call_site).and_then(|c| c.result)
                        {
                            definitions
                                .entry(result)
                                .or_default()
                                .push(PathDefinition::Call(*call_site));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(Self { definitions })
    }

    /// Owned index table and per-value definition vectors.
    pub fn allocated_heap_bytes(&self) -> usize {
        let mut heap =
            brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap::allocated();
        heap.map(&self.definitions);
        for definitions in self.definitions.values() {
            heap.vec(definitions);
        }
        heap.total()
    }

    /// Canonicalize the value bound to a lock port to an access path, or say
    /// why it cannot be.
    pub fn path(
        &self,
        semantics: &ProcedureSemantics,
        value: ValueId,
        acquisition: CallSiteId,
        lockset: &Lockset,
        request: &mut CfgAlgorithmRequest<'_>,
    ) -> Result<Result<LockPath, LockIdentityUnknown>, CfgAlgorithmError<ProgramPointId>> {
        let definitions = &self.definitions;
        let mut fields = Vec::new();
        let mut current = value;
        let mut point = semantics
            .call_site(acquisition)
            .expect("acquisition belongs to procedure")
            .point;
        let acquisition_point = point;
        let mut last_local = None;
        let mut visited = HashSet::new();
        loop {
            request.visit_node()?;
            if !visited.insert(current) {
                return Ok(Err(LockIdentityUnknown::NotSingleDefinition));
            }
            let kind = &semantics
                .value(current)
                .expect("lock value belongs to the procedure")
                .kind;
            match kind {
                SemanticValueKind::Receiver { .. } => {
                    match lockset.binding_source(
                        current,
                        point,
                        LockIdentityUnknown::ParameterReassigned,
                        request,
                    )? {
                        Ok(Some((source, write))) => {
                            current = source;
                            point = write;
                            continue;
                        }
                        Err(reason) => return Ok(Err(reason)),
                        Ok(None) => {}
                    }
                    fields.reverse();
                    return Ok(Ok(LockPath {
                        root: LockRoot::Receiver(current),
                        fields,
                    }));
                }
                SemanticValueKind::Parameter { ordinal, name, .. } => {
                    match lockset.binding_source(
                        current,
                        point,
                        LockIdentityUnknown::ParameterReassigned,
                        request,
                    )? {
                        Ok(Some((source, write))) => {
                            current = source;
                            point = write;
                            continue;
                        }
                        Err(reason) => return Ok(Err(reason)),
                        Ok(None) => {}
                    }
                    fields.reverse();
                    return Ok(Ok(LockPath {
                        root: LockRoot::Parameter {
                            value: current,
                            ordinal: *ordinal,
                            name: name.clone(),
                        },
                        fields,
                    }));
                }
                SemanticValueKind::Local => {
                    last_local = Some(current);
                    match lockset.binding_source(
                        current,
                        point,
                        LockIdentityUnknown::LocalReassigned,
                        request,
                    )? {
                        Ok(Some((source, write))) => {
                            current = source;
                            point = write;
                            continue;
                        }
                        Err(reason) => return Ok(Err(reason)),
                        Ok(None) => {}
                    }
                }
                _ => {}
            }
            // An assignment and its matching flow row are one definition.
            let mut defined = definitions.get(&current).map(Vec::as_slice).unwrap_or(&[]);
            request.visit_pairs(defined.len())?;
            if let [PathDefinition::Copy(first, first_point), rest @ ..] = defined
                && rest
                    .iter()
                    .all(|other| matches!(other, PathDefinition::Copy(copy, p) if copy == first && p == first_point))
            {
                defined = &defined[..1];
            }
            let [single] = defined else {
                return Ok(Err(LockIdentityUnknown::NotSingleDefinition));
            };
            match *single {
                PathDefinition::Copy(source, defined_at) => {
                    current = source;
                    point = defined_at;
                }
                PathDefinition::Call(call) => {
                    // A local initialized from a call (an `Arc` clone, a freshly
                    // constructed lock) is its own root only when that local has
                    // one definition in the whole procedure: its initializer.
                    // `binding_definitions` holds a local exactly when it has
                    // more than one write or a write without an exact source;
                    // raw pointer and macro writes are tracked separately. A
                    // local assigned a second call result would otherwise name
                    // two different objects under one declaration identity.
                    let Some(local) = last_local else {
                        return Ok(Err(LockIdentityUnknown::CallResult(call)));
                    };
                    request.visit_node()?;
                    if lockset.binding_definitions.contains_key(&local)
                        || lockset.raw_binding_writes.contains_key(&local)
                    {
                        return Ok(Err(LockIdentityUnknown::LocalReassigned));
                    }
                    fields.reverse();
                    return Ok(Ok(LockPath {
                        root: LockRoot::Local(local),
                        fields,
                    }));
                }
                PathDefinition::Load(location, defined_at) => {
                    match &semantics
                        .memory_location(location)
                        .expect("load names a memory location of the procedure")
                        .kind
                    {
                        MemoryLocationKind::Field { base, member } => {
                            fields.push(member.clone());
                            current = *base;
                            point = defined_at;
                        }
                        MemoryLocationKind::Static { member } => {
                            if lockset.unknown_binding_write_reaches(acquisition_point, request)? {
                                return Ok(Err(LockIdentityUnknown::StaticReassigned));
                            }
                            for &(id, location, write) in &lockset.static_writes {
                                request.visit_node()?;
                                if (write == acquisition_point || lockset.reaching.reaches_in(acquisition_point.index(), id))
                                    && semantics.memory_location(location).is_some_and(|location| matches!(&location.kind, MemoryLocationKind::Static { member: written } if written == member))
                                {
                                    return Ok(Err(LockIdentityUnknown::StaticReassigned));
                                }
                            }
                            fields.reverse();
                            return Ok(Ok(LockPath {
                                root: LockRoot::Static(member.clone()),
                                fields,
                            }));
                        }
                        _ => return Ok(Err(LockIdentityUnknown::UnsupportedProjection)),
                    }
                }
            }
        }
    }
}

impl Hold {
    pub const LABELS: &'static [&'static str] = &["must", "may", "unknown"];

    pub const fn label(&self) -> &'static str {
        match self {
            Self::Must => "must",
            Self::May => "may",
            Self::Unknown(_) => "unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inline_project::InlineTestProject;
    use brokk_bifrost_analysis::analyzer::semantic::cfg_algorithms::{
        CfgAlgorithmBudget, CfgAlgorithmWork,
    };
    use brokk_bifrost_analysis::analyzer::semantic::{
        CancellationToken, SemanticBudget, SemanticRequest,
    };
    use brokk_bifrost_analysis::analyzer::{AnalyzerConfig, Language};
    use brokk_bifrost_test_macros::hardwon;

    struct NoHops;
    impl ReceiverPayloadHops for NoHops {
        fn receiver_payload_hop(
            &mut self,
            _: &SemanticCallSite,
            _: &mut CfgAlgorithmRequest<'_>,
        ) -> Result<GuardPayloadHop, CfgAlgorithmError<ProgramPointId>> {
            Ok(GuardPayloadHop::Other)
        }
    }

    #[test]
    fn procedure_gap_storage_is_linear_in_acquisitions_and_gaps() {
        for count in [4, 16] {
            let mut source =
                String::from("use std::sync::Mutex; fn target(lock: &Mutex<()>, choose: bool) {\n");
            for i in 0..count {
                source.push_str(&format!("let guard{i} = lock.try_lock();\n"));
            }
            for _ in 0..count {
                source.push_str("if choose { let _: Result<(), ()> = try {}; }\n");
            }
            source.push_str("probe(); }");
            let project = InlineTestProject::with_language(Language::Rust)
                .file("src/lib.rs", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut semantic_budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("src/lib.rs"),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .unwrap()
                .available_value()
                .cloned()
                .unwrap();
            let procedure = artifact
                .procedures()
                .iter()
                .find(|p| {
                    p.locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("target")
                })
                .and_then(|p| artifact.procedure_handle(p.id()))
                .unwrap();
            let semantics = procedure.semantics();
            let acquisitions: Vec<_> = semantics
                .call_sites()
                .iter()
                .filter(|call| call.receiver.is_some())
                .map(|call| LockAcquisition {
                    call: call.id,
                    lock: call.receiver.unwrap(),
                    lock_port: LockActualPort::Receiver,
                    modeled_port:
                        brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array(
                            [0; 32],
                        ),
                    mode: LockMode::Exclusive,
                    binding: AcquireBinding::Proven,
                    guard_owned: true,
                    may_fail: true,
                })
                .collect();
            assert_eq!(acquisitions.len(), count);
            let mut budget = CfgAlgorithmBudget::default();
            let solved = Lockset::solve(
                &procedure,
                &acquisitions,
                &[],
                &mut NoHops,
                &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    64 * 1024 * 1024,
                ),
            )
            .unwrap();
            assert_eq!(solved.regions.len(), count);
            assert_eq!(solved.gap_list_builds, 1, "one gap list per solve");
            for call in semantics.call_sites() {
                let mut projection_budget = CfgAlgorithmBudget::default();
                let mut request = CfgAlgorithmRequest::new(&mut projection_budget, &cancellation);
                let gaps = solved
                    .unlowered_regions_before(&procedure, call.id, &mut request)
                    .unwrap();
                assert!(std::ptr::eq(gaps, solved.regions.as_slice()));
                for row in solved.held_at(&procedure, call.id, &mut request).unwrap() {
                    assert!(matches!(
                        row.hold,
                        Hold::Unknown(HoldUnknown::ControlGap { .. })
                    ));
                    assert!(row.causes.iter().all(|cause| !gaps.contains(cause)));
                }
            }
            assert_eq!(solved.gap_list_builds, 1, "projection reuses the list");
            let staged = solved
                .definitions
                .iter()
                .filter(|definition| match definition {
                    Definition::Region => true,
                    Definition::Unknown {
                        cause: HoldUnknown::ControlGap { gap, .. },
                        ..
                    } => semantics.gap(*gap).is_some_and(is_unlowered_region),
                    _ => false,
                })
                .count();
            assert_eq!(
                staged, count,
                "one staged definition per procedure gap, independent of acquisition count"
            );
        }
    }

    #[test]
    fn long_carrier_chain_stores_linear_nonlocal_transfers() {
        let mut source = String::from(
            "use std::sync::Mutex; fn target(lock: &Mutex<()>) { let v0 = lock.try_lock();\n",
        );
        for i in 1..=64 {
            source.push_str(&format!("let v{i} = v{};\n", i - 1));
        }
        source.push_str("drop(v64); }");
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("target")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let semantics = procedure.semantics();
        let acquire = semantics
            .call_sites()
            .iter()
            .find(|call| call.receiver.is_some())
            .unwrap();
        let acquisition = LockAcquisition {
            call: acquire.id,
            lock: acquire.receiver.unwrap(),
            lock_port: LockActualPort::Receiver,
            modeled_port: brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array(
                [0; 32],
            ),
            mode: LockMode::Exclusive,
            binding: AcquireBinding::Proven,
            guard_owned: true,
            may_fail: true,
        };
        let mut budget = CfgAlgorithmBudget::default();
        let guard = trace_guard(
            semantics,
            &acquisition,
            &mut NoHops,
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
        )
        .unwrap();
        let event_count: usize = semantics
            .points()
            .iter()
            .map(|point| point.events.len())
            .sum();
        assert!(
            guard.nonlocal_transfer_count > 0,
            "fixture must contain nonlocal transfers"
        );
        assert!(
            guard.nonlocal_transfer_count <= event_count,
            "each transfer event is stored at most once"
        );
    }

    #[test]
    fn shared_carrier_alone_needs_preliminary_solve() {
        struct IdentityHops;
        impl ReceiverPayloadHops for IdentityHops {
            fn receiver_payload_hop(
                &mut self,
                _: &SemanticCallSite,
                _: &mut CfgAlgorithmRequest<'_>,
            ) -> Result<GuardPayloadHop, CfgAlgorithmError<ProgramPointId>> {
                Ok(GuardPayloadHop::Identity)
            }
        }
        let source = "use std::sync::Mutex; fn target(a: &Mutex<()>, b: &Mutex<()>, choose: bool) { let x; if choose { x = a.try_lock(); } else { x = b.try_lock(); } let guard = x.unwrap(); probe(); drop(guard); }";
        let project = InlineTestProject::with_language(Language::Rust)
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("src/lib.rs"),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| {
                p.locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|s| s.name())
                    == Some("target")
            })
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let semantics = procedure.semantics();
        let mut calls: Vec<_> = semantics.call_sites().iter().collect();
        calls.sort_by_key(|call| {
            semantics
                .source_mapping(call.source)
                .unwrap()
                .locator
                .anchor()
                .span()
                .start_byte()
        });
        let acquisitions: Vec<_> = calls[..2]
            .iter()
            .map(|call| LockAcquisition {
                call: call.id,
                lock: call.receiver.unwrap(),
                lock_port: LockActualPort::Receiver,
                modeled_port: brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array(
                    [0; 32],
                ),
                mode: LockMode::Exclusive,
                binding: AcquireBinding::Proven,
                guard_owned: true,
                may_fail: true,
            })
            .collect();
        let mut budget = CfgAlgorithmBudget::default();
        let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
        let solved = Lockset::solve(
            &procedure,
            &acquisitions,
            &[],
            &mut IdentityHops,
            &mut request,
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                64 * 1024 * 1024,
            ),
        )
        .unwrap();
        assert_eq!(
            solved.preliminary_solves, 1,
            "shared carrier needs one preliminary pass"
        );
    }

    struct CancelDuringTrace {
        cancellation: CancellationToken,
        called: bool,
    }
    impl ReceiverPayloadHops for CancelDuringTrace {
        fn receiver_payload_hop(
            &mut self,
            _: &SemanticCallSite,
            _: &mut CfgAlgorithmRequest<'_>,
        ) -> Result<GuardPayloadHop, CfgAlgorithmError<ProgramPointId>> {
            Ok(GuardPayloadHop::Other)
        }
        fn is_error_propagation_payload(&mut self, _: ValueId) -> bool {
            self.called = true;
            self.cancellation.cancel();
            false
        }
    }

    #[test]
    #[hardwon(
        "#13611: reused guard bindings and projection/tracing ignored acquisition origin and request controls"
    )]
    fn selected_call_projection_is_linear_and_cancellable() {
        let mut projection_work = Vec::new();
        for probes in [1, 80] {
            let mut source = String::from("function target(lock: object) {\n");
            for index in 0..6 {
                source.push_str(&format!("const guard{index} = acquire(lock);\n"));
            }
            source.push_str(&"probe();\n".repeat(probes));
            source.push_str("}\n");
            source.push_str("function reused(a: object, b: object) { var g = acquire(a); consume(g); probe(); var g = acquire(b); probe(); }\n");
            let project = InlineTestProject::with_language(Language::TypeScript)
                .file("locks.ts", source)
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let cancellation = CancellationToken::default();
            let mut semantic_budget = SemanticBudget::default();
            let artifact = workspace
                .materialize_program_semantics(
                    &project.file("locks.ts"),
                    &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
                )
                .expect("materialize fixture")
                .available_value()
                .cloned()
                .expect("fixture artifact");
            let procedure = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("target")
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("target procedure");
            let semantics = procedure.semantics();
            let mut calls: Vec<_> = semantics.call_sites().iter().collect();
            calls.sort_by_key(|call| {
                semantics
                    .source_mapping(call.source)
                    .unwrap()
                    .locator
                    .anchor()
                    .span()
                    .start_byte()
            });
            assert_eq!(calls.len(), 6 + probes);
            let acquisitions: Vec<_> = calls[..6]
                .iter()
                .enumerate()
                .map(|(index, call)| LockAcquisition {
                    call: call.id,
                    lock: call.arguments[0].value,
                    lock_port: LockActualPort::Argument(0),
                    modeled_port:
                        brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array(
                            [0; 32],
                        ),
                    mode: LockMode::Exclusive,
                    guard_owned: true,
                    may_fail: false,
                    binding: if index == 0 {
                        AcquireBinding::ProjectedHeapPortNotModeled
                    } else {
                        AcquireBinding::Proven
                    },
                })
                .collect();
            let cancelled = CancellationToken::default();
            cancelled.cancel();
            let mut cancelled_budget = CfgAlgorithmBudget::default();
            assert!(matches!(
                Lockset::solve(
                    &procedure,
                    &acquisitions,
                    &[],
                    &mut NoHops,
                    &mut CfgAlgorithmRequest::new(&mut cancelled_budget, &cancelled),
                    &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                        64 * 1024 * 1024
                    ),
                ),
                Err(LocksetSolveError::Cfg(CfgAlgorithmError::Cancelled { .. }))
            ));
            let mut budget = CfgAlgorithmBudget::default();
            let lockset = Lockset::solve(
                &procedure,
                &acquisitions,
                &[],
                &mut NoHops,
                &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    64 * 1024 * 1024,
                ),
            )
            .expect("solve fixture");
            assert_eq!(
                lockset.preliminary_solves, 0,
                "unshared carriers need no preliminary pass"
            );
            let selected = calls.last().unwrap();
            let boundary = GuardReturnBoundary {
                call: calls[0].id,
                cause: GuardReturnCause::ReturnsLockGuard,
                mode: GuardReturnMode::Exclusive,
            };
            let mut boundary_budget = CfgAlgorithmBudget::default();
            let mut boundary_request =
                CfgAlgorithmRequest::new(&mut boundary_budget, &cancellation);
            let boundary_solve = Lockset::solve(
                &procedure,
                &[],
                &[boundary],
                &mut NoHops,
                &mut boundary_request,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    64 * 1024 * 1024,
                ),
            )
            .unwrap();
            assert!(
                boundary_solve
                    .returned_guards_before(&procedure, calls[0].id, &mut boundary_request)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(
                boundary_solve
                    .returned_guards_before(&procedure, selected.id, &mut boundary_request)
                    .unwrap(),
                vec![boundary]
            );
            let before = budget.used();
            let rows = lockset
                .held_at(
                    &procedure,
                    selected.id,
                    &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
                )
                .expect("selected projection");
            assert_eq!(rows.len(), 6);
            assert!(rows.iter().any(|row| matches!(
                row.hold,
                Hold::Unknown(HoldUnknown::ProjectedHeapPortNotModeled)
            )));
            assert!(rows.iter().all(|row| row.call == selected.id));
            let work = budget.used().node_visits - before.node_visits;
            // One call, one scan of its reaching definitions, one acquisition
            // pass. Additional unselected probe calls cost no projection work.
            let definitions = lockset.definitions.len();
            assert!(work >= 1 + definitions + acquisitions.len());
            assert!(
                work <= 1
                    + acquisitions.len()
                    + definitions.saturating_mul(1 + definitions.max(1).ilog2() as usize + 1)
            );
            projection_work.push(work);

            let mut limited = CfgAlgorithmBudget::new(CfgAlgorithmWork {
                node_visits: work - 1,
                edge_visits: usize::MAX,
            });
            assert!(matches!(
                lockset.held_at(
                    &procedure,
                    selected.id,
                    &mut CfgAlgorithmRequest::new(&mut limited, &cancellation)
                ),
                Err(CfgAlgorithmError::ExceededBudget(_))
            ));
            cancellation.cancel();
            assert!(matches!(
                lockset.held_at(
                    &procedure,
                    selected.id,
                    &mut CfgAlgorithmRequest::new(&mut budget, &cancellation)
                ),
                Err(CfgAlgorithmError::Cancelled { .. })
            ));
            let tracing_cancellation = CancellationToken::default();
            let mut oracle = CancelDuringTrace {
                cancellation: tracing_cancellation.clone(),
                called: false,
            };
            let mut tracing_budget = CfgAlgorithmBudget::default();
            let failure = Lockset::solve(
                &procedure,
                &acquisitions,
                &[],
                &mut oracle,
                &mut CfgAlgorithmRequest::new(&mut tracing_budget, &tracing_cancellation),
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    64 * 1024 * 1024,
                ),
            );
            assert!(
                oracle.called,
                "cancellation was raised during carrier propagation"
            );
            let Err(LocksetSolveError::Cfg(CfgAlgorithmError::Cancelled { work })) = failure else {
                panic!("tracing cancellation must stop the solve before reaching definitions");
            };
            assert_eq!(work, tracing_budget.used());
            assert!(work.node_visits > 0);
            assert_eq!(work.edge_visits, 0, "CFG solving must not have started");

            // This language has no scoped guard owner. A stale consume of the
            // reused binding must neither taint the future acquire nor supply
            // a release proof after its event candidate is filtered out.
            let reused = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .locator()
                        .declaration()
                        .segments()
                        .last()
                        .and_then(|s| s.name())
                        == Some("reused")
                })
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .unwrap();
            let reused_semantics = reused.semantics();
            let mut calls: Vec<_> = reused_semantics.call_sites().iter().collect();
            calls.sort_by_key(|call| {
                reused_semantics
                    .source_mapping(call.source)
                    .unwrap()
                    .locator
                    .anchor()
                    .span()
                    .start_byte()
            });
            assert_eq!(calls.len(), 5);
            let temporary = HoldUnknown::TemporaryGuardReleaseNotModeled;
            let escaped = HoldUnknown::Escape {
                kind: EscapeKind::MovedIntoCall,
                point: calls[1].point,
            };
            let other = HoldUnknown::CarrierUsedOtherwise {
                use_kind: CarrierUse::DanglingCopy,
                point: calls[4].point,
            };
            let mut causes = [other, temporary, escaped];
            let mut reversed = [escaped, temporary, other];
            causes.sort_unstable_by_key(|cause| unknown_priority(*cause));
            reversed.sort_unstable_by_key(|cause| unknown_priority(*cause));
            assert_eq!(
                causes, reversed,
                "cause priority is independent of traversal order"
            );
            assert_eq!(causes[0], temporary, "temporary release uncertainty wins");
            let acquisitions: Vec<_> = [0, 3]
                .into_iter()
                .map(|index| LockAcquisition {
                    call: calls[index].id,
                    lock: calls[index].arguments[0].value,
                    lock_port: LockActualPort::Argument(0),
                    modeled_port:
                        brokk_bifrost_analysis::analyzer::semantic::StableDigest::from_array(
                            [0; 32],
                        ),
                    mode: LockMode::Exclusive,
                    guard_owned: true,
                    may_fail: false,
                    binding: AcquireBinding::Proven,
                })
                .collect();
            let cancellation = CancellationToken::default();
            let mut budget = CfgAlgorithmBudget::default();
            let mut request = CfgAlgorithmRequest::new(&mut budget, &cancellation);
            let scoped = Lockset::solve(
                &reused,
                &acquisitions,
                &[],
                &mut NoHops,
                &mut request,
                &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                    64 * 1024 * 1024,
                ),
            )
            .unwrap();
            let before_second_acquire = scoped.held_at(&reused, calls[2].id, &mut request).unwrap();
            assert!(
                !before_second_acquire
                    .iter()
                    .any(|hold| hold.acquisition.call == calls[3].id),
                "future acquire cannot inherit an earlier consume: {before_second_acquire:?}"
            );
            let traced = trace_guard(
                reused_semantics,
                &acquisitions[1],
                &mut NoHops,
                &mut request,
            )
            .unwrap();
            assert!(
                traced.unknown.iter().any(|cause| matches!(cause,
                HoldUnknown::Escape { kind: EscapeKind::MovedIntoCall, point }
                    if *point == calls[1].point)),
                "fixture must expose the stale pre-acquisition consume candidate: {:?}",
                traced.unknown
            );
            assert!(
                traced
                    .unknown
                    .contains(&HoldUnknown::TemporaryGuardReleaseNotModeled),
                "other use candidates cannot replace intrinsic lifetime uncertainty: {:?}",
                traced.unknown
            );
            let after_second_acquire = scoped.held_at(&reused, calls[4].id, &mut request).unwrap();
            assert!(
                after_second_acquire
                    .iter()
                    .any(|hold| hold.acquisition.call == calls[3].id
                        && matches!(
                            hold.hold,
                            Hold::Unknown(HoldUnknown::TemporaryGuardReleaseNotModeled)
                        )),
                "filtered stale uses cannot prove an unscoped release: {after_second_acquire:?}"
            );
        }
        assert_eq!(projection_work[0], projection_work[1]);
    }
    #[test]
    fn binding_kill_staging_is_linear_in_writes() {
        let count = 128;
        let mut source = String::from("function target(a: object, b: object) {\n");
        source.push_str(&"a = b;\n".repeat(count));
        source.push_str("probe(a); }\n");
        let project = InlineTestProject::with_language(Language::TypeScript)
            .file("writes.ts", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let cancellation = CancellationToken::default();
        let mut semantic_budget = SemanticBudget::default();
        let artifact = workspace
            .materialize_program_semantics(
                &project.file("writes.ts"),
                &mut SemanticRequest::new(&mut semantic_budget, &cancellation),
            )
            .unwrap()
            .available_value()
            .cloned()
            .unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure
                    .locator()
                    .declaration()
                    .segments()
                    .last()
                    .and_then(|segment| segment.name())
                    == Some("target")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        let mut budget = CfgAlgorithmBudget::default();
        let result = Lockset::solve(
            &procedure,
            &[],
            &[],
            &mut NoHops,
            &mut CfgAlgorithmRequest::new(&mut budget, &cancellation),
            &brokk_bifrost_core::retention_budget::RetentionBudget::for_test_capacity(
                64 * 1024 * 1024,
            ),
        )
        .unwrap();
        assert!(result.grouped_write_entries >= count);
        assert!(
            result.grouped_write_entries <= count * 3 + 10,
            "one staged entry per emitted write, not a pair per definition: {}",
            result.grouped_write_entries
        );
    }
}
