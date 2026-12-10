//! Query-only opt-in admitted-pattern relation delta. Persisted IR never holds these proofs.
//!
//! Each entry binds one exact `GuardedPatternProjection` candidate (validated against the
//! procedure's own placeholder assignment and linked `Values` gap) to a receipt-attested
//! virtual field `MemoryLoad` (`whole_value.field[k] -> binder`). Relation replacement and
//! gap discharge are produced and consumed atomically from this same immutable delta.

use std::collections::HashSet;

use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;

use crate::analyzer::semantic::{
    AccessPathRoot, OracleContractError, ProcedureHandle, ProgramPointId, SemanticCapability,
    SemanticEffect, SemanticGapDischarge, SemanticGapId, SemanticGapImpact, SemanticGapKind,
    SemanticGapSubject, SemanticOutcome, SemanticValueKind, SemanticWork, StableDigest,
    ValueFlowEndpoint,
};

/// Outcome state folded into composition's opt-in projection identity so
/// non-complete or interrupted states never collide with plain `None` or a raw
/// plain payload digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProjectionOutcomeTag {
    Complete,
    Unknown,
    Unsupported,
    Unproven,
    Ambiguous,
    Cancelled,
    ExceededBudget,
}

impl ProjectionOutcomeTag {
    pub fn of<T>(outcome: &SemanticOutcome<T>) -> Self {
        match outcome {
            SemanticOutcome::Complete { .. } => Self::Complete,
            SemanticOutcome::Unknown { .. } => Self::Unknown,
            SemanticOutcome::Unsupported { .. } => Self::Unsupported,
            SemanticOutcome::Unproven { .. } => Self::Unproven,
            SemanticOutcome::Ambiguous { .. } => Self::Ambiguous,
            SemanticOutcome::Cancelled { .. } => Self::Cancelled,
            SemanticOutcome::ExceededBudget { .. } => Self::ExceededBudget,
        }
    }

    const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::Complete => b"complete",
            Self::Unknown => b"unknown",
            Self::Unsupported => b"unsupported",
            Self::Unproven => b"unproven",
            Self::Ambiguous => b"ambiguous",
            Self::Cancelled => b"cancelled",
            Self::ExceededBudget => b"exceeded_budget",
        }
    }
}

/// Single canonical combiner for composition's opt-in projection identity.
///
/// Every payload state (`Complete`, `Unknown`, `Unsupported`, `Unproven`,
/// `Ambiguous`, `Cancelled`, `ExceededBudget`) and every pattern-delta state is
/// folded under the distinct tagged domain `bifrost-compose-projection-identity:v2`.
///
/// Returns `None` only when BOTH payload and pattern outcomes are `Complete`
/// with `None` identities (an ordinary procedure with neither payload
/// projection nor guarded pattern candidates). Every other combination returns
/// `Some(digest)` in the distinct opt-in domain so it can never collide with
/// plain `None` or with a raw plain payload digest.
pub fn combine_projection_identities(
    payload_tag: ProjectionOutcomeTag,
    payload: Option<StableDigest>,
    pattern_tag: ProjectionOutcomeTag,
    pattern: Option<StableDigest>,
) -> Option<StableDigest> {
    if payload_tag == ProjectionOutcomeTag::Complete
        && pattern_tag == ProjectionOutcomeTag::Complete
        && payload.is_none()
        && pattern.is_none()
    {
        return None;
    }
    let mut digest = CanonicalHasher::new(b"bifrost-compose-projection-identity:v2");
    digest.value(payload_tag.as_bytes());
    match payload {
        Some(id) => {
            digest.value(b"payload:some");
            digest.value(id.as_bytes());
        }
        None => digest.value(b"payload:none"),
    }
    digest.value(pattern_tag.as_bytes());
    match pattern {
        Some(id) => {
            digest.value(b"pattern:some");
            digest.value(id.as_bytes());
        }
        None => digest.value(b"pattern:none"),
    }
    Some(StableDigest::from_array(digest.finish()))
}

/// Typed virtual event index locating the exact placeholder assignment that an
/// admitted guarded pattern candidate supersedes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AdmittedPatternEventIndex {
    pub point: ProgramPointId,
    pub placeholder_event: u32,
    pub candidate_ordinal: u32,
}

/// One receipt-bound virtual field `MemoryLoad` (`whole_value.field[k] -> binder`)
/// paired with the exact `Values` gap it discharges atomically.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AdmittedPatternRelation {
    pub index: AdmittedPatternEventIndex,
    pub gap: SemanticGapId,
    pub payload_gap: Option<SemanticGapId>,
    pub source: ValueFlowEndpoint,
    pub target: ValueFlowEndpoint,
    pub receipt_digest: StableDigest,
    pub field_id: Box<str>,
    pub pack_digest: Box<str>,
    pub record_id: Box<str>,
    pub selected_constructor: Box<str>,
}

/// Opt-in admitted-pattern relation delta for one procedure.
///
/// `identity` is `Some(_)` whenever the procedure has at least one guarded pattern
/// candidate examined in opt-in mode — including when every candidate was rejected —
/// so opt-in caches never alias plain (`None`) products and pack activation invalidates
/// cleanly. `entries` holds only admitted candidates; `limitations` holds only
/// non-cancelled `Unavailable` admission stops so openness fails closed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SelectedPatternRelationDelta {
    pub identity: Option<StableDigest>,
    pub entries: Box<[AdmittedPatternRelation]>,
    pub limitations: Box<[Box<str>]>,
}

impl SelectedPatternRelationDelta {
    /// Rows retained by this opt-in delta, separate from proof scan work.
    pub fn retained_census(&self) -> SemanticWork {
        SemanticWork {
            nested_entries: self
                .entries
                .len()
                .saturating_mul(2)
                .saturating_add(
                    self.entries
                        .iter()
                        .filter(|entry| entry.payload_gap.is_some())
                        .count(),
                )
                .saturating_add(self.limitations.len()),
            ..Default::default()
        }
    }

    /// Whether opt-in admission examined guarded pattern candidates for this procedure.
    pub fn affected(&self) -> bool {
        self.identity.is_some()
    }

    /// Whether this delta modifies relations, discharges gaps, or adds limitations
    /// relative to the plain procedure projection.
    pub fn has_effects(&self) -> bool {
        !self.entries.is_empty() || !self.limitations.is_empty()
    }

    pub fn entry_at(&self, point: ProgramPointId, event: u32) -> Option<&AdmittedPatternRelation> {
        self.entries
            .binary_search_by_key(&(point, event), |entry| {
                (entry.index.point, entry.index.placeholder_event)
            })
            .ok()
            .map(|index| &self.entries[index])
    }

    pub fn discharges_gap(&self, gap: SemanticGapId) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.gap == gap || entry.payload_gap == Some(gap))
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of_val(self.entries.as_ref())
            .saturating_add(std::mem::size_of_val(self.limitations.as_ref()));
        for limitation in &self.limitations {
            bytes = bytes.saturating_add(limitation.len());
        }
        for entry in &self.entries {
            bytes = bytes
                .saturating_add(entry.field_id.len())
                .saturating_add(entry.pack_digest.len())
                .saturating_add(entry.record_id.len())
                .saturating_add(entry.selected_constructor.len());
        }
        bytes
    }
}

/// The opaque payload immediately preceding the unique placeholder assignment
/// belongs to that placeholder. Other gaps and other binders remain untouched.
#[doc(hidden)]
pub fn pattern_placeholder_payload_gap(
    procedure: &ProcedureHandle,
    point_id: ProgramPointId,
    binder: crate::analyzer::semantic::ValueId,
) -> Option<SemanticGapId> {
    let semantics = procedure.semantics();
    let point = semantics.point(point_id)?;
    let mut assignments = point
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            let SemanticEffect::Assignment { target, value } = event.effect else {
                return None;
            };
            (target == binder
                && semantics
                    .value(value)
                    .is_some_and(|v| v.kind == SemanticValueKind::Temporary))
            .then_some((index, value))
        });
    let (index, payload) = assignments.next()?;
    if assignments.next().is_some() {
        return None;
    }
    let SemanticEffect::Gap { gap: id } = point.events.get(index.checked_sub(1)?)?.effect else {
        return None;
    };
    let gap = semantics.gaps().get(id.index())?;
    (gap.id == id
        && gap.point == point_id
        && gap.subject == SemanticGapSubject::Value(payload)
        && gap.capability == SemanticCapability::LocalFlow
        && gap.kind == SemanticGapKind::Unsupported
        && gap.discharge == SemanticGapDischarge::DataDependency
        && gap.impacts.contains(SemanticGapImpact::ValueFlow))
    .then_some(id)
}

/// Every opaque payload gap a guarded pattern candidate in `procedure` pairs
/// with its placeholder, found by [`pattern_placeholder_payload_gap`].
///
/// An admitted selected-pattern relation replaces the candidate's placeholder
/// assignment, so its fallback payload's data-dependency gap is discharged
/// atomically with the binder's `Values` gap. Consumers that admit snapshot
/// discharges, such as owned-carrier guard proofs, enumerate this set to admit
/// exactly those payload gaps and no other non-`Values` obligation.
///
/// Candidates whose admission was rejected or unavailable still contribute
/// their pairing here; callers must additionally require the snapshot's own
/// discharge (`ValueFlowSnapshot::gap_is_discharged`) before admitting one.
/// Callers that need set membership deduplicate the returned ids.
#[doc(hidden)]
pub fn pattern_payload_gaps(
    procedure: &ProcedureHandle,
) -> impl Iterator<Item = SemanticGapId> + '_ {
    procedure
        .semantics()
        .guarded_pattern_projections()
        .iter()
        .filter_map(|candidate| {
            pattern_placeholder_payload_gap(procedure, candidate.point, candidate.binder)
        })
}

/// Validate that every entry of `delta` corresponds exactly to one guarded pattern
/// candidate, its single placeholder assignment, and its linked `Values` gap in `procedure`.
pub(crate) fn validate_pattern_delta_against_procedure(
    procedure: &ProcedureHandle,
    delta: &SelectedPatternRelationDelta,
) -> Result<(), OracleContractError> {
    if !delta.affected() && (!delta.entries.is_empty() || !delta.limitations.is_empty()) {
        return Err(OracleContractError::InvalidRelationIdentity);
    }
    if delta.entries.windows(2).any(|pair| {
        (pair[0].index.point, pair[0].index.placeholder_event)
            >= (pair[1].index.point, pair[1].index.placeholder_event)
    }) {
        return Err(OracleContractError::InvalidRelationIdentity);
    }
    let semantics = procedure.semantics();
    let mut seen_candidates = HashSet::new();
    let mut seen_gaps = HashSet::new();
    for entry in &delta.entries {
        if !seen_candidates.insert(entry.index.candidate_ordinal) || !seen_gaps.insert(entry.gap) {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let candidate = semantics
            .guarded_pattern_projections()
            .get(entry.index.candidate_ordinal as usize)
            .ok_or(OracleContractError::InvalidRelationIdentity)?;
        if candidate.ordinal != entry.index.candidate_ordinal
            || candidate.point != entry.index.point
            || candidate.gap != Some(entry.gap)
            || entry.payload_gap
                != pattern_placeholder_payload_gap(procedure, candidate.point, candidate.binder)
        {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let gap = semantics
            .gaps()
            .get(entry.gap.index())
            .ok_or(OracleContractError::InvalidRelationIdentity)?;
        if gap.id != entry.gap
            || gap.point != candidate.point
            || gap.subject != SemanticGapSubject::Value(candidate.binder)
            || gap.capability != SemanticCapability::Values
            || gap.kind != SemanticGapKind::Unsupported
            || !gap.impacts.contains(SemanticGapImpact::ValueFlow)
        {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let point = semantics
            .point(candidate.point)
            .ok_or(OracleContractError::InvalidRelationIdentity)?;
        if !point
            .events
            .iter()
            .any(|event| matches!(event.effect, SemanticEffect::Gap { gap: id } if id == entry.gap))
        {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let event = point
            .events
            .get(entry.index.placeholder_event as usize)
            .ok_or(OracleContractError::InvalidRelationIdentity)?;
        let SemanticEffect::Assignment { target, value } = event.effect else {
            return Err(OracleContractError::InvalidRelationIdentity);
        };
        if target != candidate.binder
            || !semantics
                .value(value)
                .is_some_and(|row| matches!(row.kind, SemanticValueKind::Temporary))
        {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let placeholder_count = point
            .events
            .iter()
            .filter(|ev| {
                matches!(
                    ev.effect,
                    SemanticEffect::Assignment { target: t, value: v }
                        if t == candidate.binder
                            && semantics
                                .value(v)
                                .is_some_and(|row| matches!(row.kind, SemanticValueKind::Temporary))
                )
            })
            .count();
        if placeholder_count != 1 {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let expected_target = ValueFlowEndpoint::for_value(
            procedure
                .value_handle(candidate.binder)
                .ok_or(OracleContractError::InvalidRelationIdentity)?,
        );
        if entry.target != expected_target {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let ValueFlowEndpoint::Location(location) = &entry.source else {
            return Err(OracleContractError::InvalidRelationIdentity);
        };
        location.object().validate_at(procedure)?;
        location.path().validate_at(procedure)?;
        if !location.path().is_exact() || location.path().selectors().len() != 1 {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        let expected_root = match ValueFlowEndpoint::for_value(
            procedure
                .value_handle(candidate.whole_value)
                .ok_or(OracleContractError::InvalidRelationIdentity)?,
        ) {
            ValueFlowEndpoint::Value(value) => AccessPathRoot::Value(value),
            ValueFlowEndpoint::Port(port) => AccessPathRoot::ProcedurePort(port),
            ValueFlowEndpoint::Location(_) => {
                return Err(OracleContractError::InvalidRelationIdentity);
            }
        };
        if location.path().root() != &expected_root {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
        if entry.field_id.is_empty()
            || entry.pack_digest.is_empty()
            || entry.record_id.is_empty()
            || entry.selected_constructor.is_empty()
        {
            return Err(OracleContractError::InvalidRelationIdentity);
        }
    }
    Ok(())
}
