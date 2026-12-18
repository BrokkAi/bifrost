//! Transient checks for source operands in selected eager lowering forms.
//!
//! Python and Scala schedule a slot only after allocating every sibling entry,
//! the segment consumer and outer continuations. Point IDs are append-only, so
//! points allocated while dispatching a slot have indices at least its watermark.
use crate::analyzer::semantic::cfg::ProcedureCfgBuilder;
use crate::analyzer::semantic::construction_memory::{
    ConstructionReservation, capacity_bytes, hash_capacity_bytes, hash_growth_bytes,
    vector_growth_bytes,
};
use crate::analyzer::semantic::lowering::{ProcedureLoweringError, ProcedureLoweringSession};
use crate::analyzer::semantic::{
    ControlEdgeKind, EvidenceCompleteness, ProgramPointId, ProofStatus, SemanticCapability,
    SemanticEffect, SemanticGapKind, SemanticGapSubject, ValueId,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};
use std::hash::Hash;

fn admit(
    reservation: &mut ConstructionReservation,
    builder: &ProcedureCfgBuilder,
    bytes: usize,
) -> Result<(), ProcedureLoweringError> {
    reservation
        .reserve(bytes)
        .map_err(|e| ProcedureLoweringError::from(builder.obligation_memory_stop(e)))
}

fn settle_growth(
    reservation: &mut ConstructionReservation,
    builder: &ProcedureCfgBuilder,
    admitted: u64,
    old: u64,
    actual: u64,
) -> Result<(), ProcedureLoweringError> {
    if actual > admitted {
        admit(reservation, builder, (actual - admitted) as usize)?;
    }
    reservation.release(old.saturating_add(admitted.saturating_sub(actual)) as usize);
    Ok(())
}

fn reserve_vec<T>(
    v: &mut Vec<T>,
    reservation: &mut ConstructionReservation,
    builder: &ProcedureCfgBuilder,
) -> Result<(), ProcedureLoweringError> {
    if v.len() == v.capacity() {
        let unit = std::mem::size_of::<T>();
        let old = capacity_bytes(unit, v.capacity());
        let growth = vector_growth_bytes(unit, v.len(), v.capacity());
        admit(reservation, builder, growth as usize)?;
        v.reserve(1);
        settle_growth(
            reservation,
            builder,
            growth,
            old,
            capacity_bytes(unit, v.capacity()),
        )?;
    }
    Ok(())
}

fn reserve_set<T: Eq + Hash>(
    set: &mut HashSet<T>,
    value: &T,
    reservation: &mut ConstructionReservation,
    builder: &ProcedureCfgBuilder,
) -> Result<(), ProcedureLoweringError> {
    if set.len() == set.capacity() && !set.contains(value) {
        let unit = std::mem::size_of::<T>();
        let old = hash_capacity_bytes(unit, set.capacity());
        let growth = hash_growth_bytes(unit, set.len(), set.capacity(), 1);
        admit(reservation, builder, growth as usize)?;
        set.reserve(1);
        settle_growth(
            reservation,
            builder,
            growth,
            old,
            hash_capacity_bytes(unit, set.capacity()),
        )?;
    }
    Ok(())
}

fn reserve_map<K: Eq + Hash, V>(
    map: &mut HashMap<K, V>,
    key: &K,
    reservation: &mut ConstructionReservation,
    builder: &ProcedureCfgBuilder,
) -> Result<(), ProcedureLoweringError> {
    if map.len() == map.capacity() && !map.contains_key(key) {
        let unit = std::mem::size_of::<(K, V)>();
        let old = hash_capacity_bytes(unit, map.capacity());
        let growth = hash_growth_bytes(unit, map.len(), map.capacity(), 1);
        admit(reservation, builder, growth as usize)?;
        map.reserve(1);
        settle_growth(
            reservation,
            builder,
            growth,
            old,
            hash_capacity_bytes(unit, map.capacity()),
        )?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct OperandSlot {
    pub node_id: usize,
    pub derives_result: bool,
    pub requires_lexical_classification: bool,
}

#[derive(Debug)]
pub struct OperandSegment {
    pub start: ProgramPointId,
    pub end: ProgramPointId,
    pub slots: std::ops::Range<usize>,
}

#[derive(Debug, Clone, Copy)]
pub struct RequiredAbort {
    pub point: ProgramPointId,
    pub require_unproven: bool,
}

#[derive(Debug)]
pub struct OperandOwner {
    pub owner_entry: ProgramPointId,
    pub consumer_point: ProgramPointId,
    pub expected_result: Option<ValueId>,
    pub continuation: Option<ProgramPointId>,
    pub segments: [Option<OperandSegment>; 2],
    pub required_aborts: [Option<RequiredAbort>; 2],
    /// A required operation has no point at which its abort could be checked.
    pub missing_abort: Option<ProgramPointId>,
    pub binding_update: Option<(ValueId, ValueId)>,
}

#[derive(Debug, Default)]
pub struct OperandObligationSummary {
    pub owners_checked: usize,
    pub slots_checked: usize,
    pub gaps_emitted: usize,
    pub value_gaps: usize,
    pub normal_control_gaps: usize,
    pub exceptional_control_gaps: usize,
    pub evaluation_misses: usize,
    pub lexical_read_misses: usize,
    pub result_misses: usize,
    pub binding_update_misses: usize,
    pub continuation_misses: usize,
    pub abort_misses: usize,
    #[cfg(test)]
    pub traversal_pops: usize,
}

#[derive(Clone, Copy)]
struct ObservedWork {
    next: ProgramPointId,
    watermark: usize,
}

#[derive(Default)]
pub struct OperandObligationAccount {
    owners: Vec<OperandOwner>,
    slots: Vec<OperandSlot>,
    segment_start: usize,
    watched_lexical_nodes: HashSet<usize>,
    observed_lexical: HashMap<(usize, ProgramPointId), Option<ValueId>>,
    watched_nodes: HashSet<usize>,
    observed_work: HashMap<(usize, ProgramPointId), ObservedWork>,
    scratch: Option<ConstructionReservation>,
}

impl OperandObligationAccount {
    pub fn begin_owner(
        &mut self,
        builder: &ProcedureCfgBuilder,
        owner: OperandOwner,
    ) -> Result<(), ProcedureLoweringError> {
        assert!(owner.segments.iter().all(Option::is_none));
        assert!(owner.required_aborts.iter().all(Option::is_none));
        let scratch = self
            .scratch
            .get_or_insert_with(|| builder.new_tracked_reservation());
        reserve_vec(&mut self.owners, scratch, builder)?;
        self.segment_start = self.slots.len();
        self.owners.push(owner);
        Ok(())
    }

    pub fn push_slot(
        &mut self,
        builder: &ProcedureCfgBuilder,
        slot: OperandSlot,
    ) -> Result<(), ProcedureLoweringError> {
        assert!(!self.owners.is_empty());
        let scratch = self.scratch.as_mut().expect("owner has scratch");
        reserve_vec(&mut self.slots, scratch, builder)?;
        reserve_set(&mut self.watched_nodes, &slot.node_id, scratch, builder)?;
        if slot.requires_lexical_classification {
            reserve_set(
                &mut self.watched_lexical_nodes,
                &slot.node_id,
                scratch,
                builder,
            )?;
            self.watched_lexical_nodes.insert(slot.node_id);
        }
        self.watched_nodes.insert(slot.node_id);
        self.slots.push(slot);
        Ok(())
    }

    pub fn end_segment(&mut self, start: ProgramPointId, end: ProgramPointId) {
        let owner = self.owners.last_mut().expect("owner enrolled");
        let slot_start = owner
            .segments
            .iter()
            .flatten()
            .last()
            .map_or(0, |segment| segment.slots.end);
        // The first segment starts at the end of the previous owner's slots.
        let slot_start = if owner.segments[0].is_none() {
            self.segment_start
        } else {
            slot_start
        };
        let segment = owner
            .segments
            .iter_mut()
            .find(|segment| segment.is_none())
            .expect("at most two segments");
        *segment = Some(OperandSegment {
            start,
            end,
            slots: slot_start..self.slots.len(),
        });
    }

    pub fn push_required_abort(&mut self, abort: RequiredAbort) {
        let owner = self.owners.last_mut().expect("owner enrolled");
        *owner
            .required_aborts
            .iter_mut()
            .find(|item| item.is_none())
            .expect("at most two aborts") = Some(abort);
    }

    pub fn observe_lexical_classification(
        &mut self,
        builder: &ProcedureCfgBuilder,
        node_id: usize,
        entry: ProgramPointId,
        binding: Option<ValueId>,
    ) -> Result<(), ProcedureLoweringError> {
        if !self.watched_lexical_nodes.contains(&node_id) {
            return Ok(());
        }
        let scratch = self.scratch.as_mut().expect("enrollment has scratch");
        let key = (node_id, entry);
        reserve_map(&mut self.observed_lexical, &key, scratch, builder)?;
        self.observed_lexical.insert(key, binding);
        Ok(())
    }

    pub fn observe_expression_work(
        &mut self,
        builder: &ProcedureCfgBuilder,
        node_id: usize,
        entry: ProgramPointId,
        next: ProgramPointId,
    ) -> Result<(), ProcedureLoweringError> {
        if self.watched_nodes.is_empty() || !self.watched_nodes.contains(&node_id) {
            return Ok(());
        }
        let scratch = self.scratch.as_mut().expect("enrollment has scratch");
        let key = (node_id, entry);
        reserve_map(&mut self.observed_work, &key, scratch, builder)?;
        self.observed_work.insert(
            key,
            ObservedWork {
                next,
                watermark: builder.point_count(),
            },
        );
        Ok(())
    }

    pub fn reconcile(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        session: &mut ProcedureLoweringSession<'_>,
        reachable: &[bool],
        lookup: impl Fn(usize) -> Option<ValueId>,
    ) -> Result<OperandObligationSummary, ProcedureLoweringError> {
        let mut summary = OperandObligationSummary::default();
        if self.owners.is_empty() {
            return Ok(summary);
        }
        debug_assert_eq!(builder.point_count(), reachable.len());
        let live = |p: ProgramPointId| reachable.get(p.index()).copied().unwrap_or(false);
        let mut temporary = builder.new_tracked_reservation();
        let mut relevant = HashSet::default();
        for owner in &self.owners {
            reserve_set(
                &mut relevant,
                &owner.consumer_point,
                &mut temporary,
                builder,
            )?;
            relevant.insert(owner.consumer_point);
            for segment in owner.segments.iter().flatten() {
                for point in [segment.start, segment.end] {
                    reserve_set(&mut relevant, &point, &mut temporary, builder)?;
                    relevant.insert(point);
                }
            }
            for abort in owner.required_aborts.iter().flatten() {
                reserve_set(&mut relevant, &abort.point, &mut temporary, builder)?;
                relevant.insert(abort.point);
            }
        }
        for work in self.observed_work.values() {
            reserve_set(&mut relevant, &work.next, &mut temporary, builder)?;
            relevant.insert(work.next);
        }
        let mut normal_outgoing: HashMap<ProgramPointId, Vec<ProgramPointId>> = HashMap::default();
        let mut exceptional = HashMap::<ProgramPointId, bool>::default();
        for edge in builder.control_edges() {
            if session.cancellation().is_cancelled() {
                return Err(ProcedureLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            let is_exceptional = matches!(
                edge.kind,
                ControlEdgeKind::Exceptional | ControlEdgeKind::AsyncExceptional
            );
            if is_exceptional && relevant.contains(&edge.source_point) {
                let proof = builder.evidence(edge.evidence);
                let unproven = proof.proof != ProofStatus::Proven
                    || proof.completeness != EvidenceCompleteness::Complete;
                reserve_map(
                    &mut exceptional,
                    &edge.source_point,
                    &mut temporary,
                    builder,
                )?;
                exceptional
                    .entry(edge.source_point)
                    .and_modify(|v| *v |= unproven)
                    .or_insert(unproven);
            } else if !is_exceptional {
                reserve_map(
                    &mut normal_outgoing,
                    &edge.source_point,
                    &mut temporary,
                    builder,
                )?;
                let targets = normal_outgoing.entry(edge.source_point).or_default();
                reserve_vec(targets, &mut temporary, builder)?;
                targets.push(edge.target_point);
            }
        }
        let mut missing = Vec::<(ProgramPointId, SemanticGapSubject, SemanticCapability)>::new();
        macro_rules! note_missing {
            ($value:expr) => {{
                reserve_vec(&mut missing, &mut temporary, builder)?;
                missing.push($value);
            }};
        }
        let mut owner_shortcut = HashMap::default();
        for (idx, owner) in self.owners.iter().enumerate() {
            let continuation = owner.continuation.filter(|next| {
                live(owner.consumer_point)
                    && normal_outgoing
                        .get(&owner.consumer_point)
                        .is_some_and(|targets| {
                            !targets.is_empty() && targets.iter().all(|target| target == next)
                        })
            });
            reserve_map(
                &mut owner_shortcut,
                &owner.owner_entry,
                &mut temporary,
                builder,
            )?;
            owner_shortcut.insert(owner.owner_entry, (idx, continuation));
        }
        let mut pending = Vec::new();
        for (owner_idx, owner) in self.owners.iter().enumerate() {
            if session.cancellation().is_cancelled() {
                return Err(ProcedureLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            summary.owners_checked += 1;
            for segment in owner.segments.iter().flatten() {
                if session.cancellation().is_cancelled() {
                    return Err(ProcedureLoweringError::Cancelled(Box::new(
                        builder.prospective_work(),
                    )));
                }
                if !live(segment.start) {
                    continue;
                }
                if segment.slots.is_empty() {
                    if segment.start != segment.end
                        && !normal_outgoing.get(&segment.start).is_some_and(|v| {
                            !v.is_empty() && v.iter().all(|target| *target == segment.end)
                        })
                        && !builder.has_gap(
                            segment.start,
                            SemanticGapSubject::Point,
                            SemanticCapability::NormalControlFlow,
                        )?
                    {
                        summary.evaluation_misses += 1;
                        note_missing!((
                            segment.start,
                            SemanticGapSubject::Point,
                            SemanticCapability::NormalControlFlow,
                        ));
                    }
                    continue;
                }
                let first = self.slots[segment.slots.start].node_id;
                let mut current = if self.observed_work.contains_key(&(first, segment.start)) {
                    Some(segment.start)
                } else {
                    normal_outgoing.get(&segment.start).and_then(|targets| {
                        targets
                            .iter()
                            .copied()
                            .find(|&p| self.observed_work.contains_key(&(first, p)))
                    })
                };
                if let Some(first_entry) = current
                    && first_entry != segment.start
                    && !normal_outgoing.get(&segment.start).is_some_and(|targets| {
                        !targets.is_empty() && targets.iter().all(|target| *target == first_entry)
                    })
                    && !builder.has_gap(
                        segment.start,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                    )?
                {
                    summary.evaluation_misses += 1;
                    note_missing!((
                        segment.start,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow
                    ));
                }
                for slot in &self.slots[segment.slots.clone()] {
                    if session.cancellation().is_cancelled() {
                        return Err(ProcedureLoweringError::Cancelled(Box::new(
                            builder.prospective_work(),
                        )));
                    }
                    summary.slots_checked += 1;
                    let Some(entry) = current else { break };
                    if !live(entry) {
                        current = Some(segment.end);
                        break;
                    }
                    let Some(&ObservedWork { next, watermark }) =
                        self.observed_work.get(&(slot.node_id, entry))
                    else {
                        current = None;
                        break;
                    };
                    if slot.requires_lexical_classification {
                        let classification = self.observed_lexical.get(&(slot.node_id, entry));
                        if classification == Some(&None) {
                            current = Some(next);
                            if entry != next {
                                reserve_vec(&mut pending, &mut temporary, builder)?;
                                pending.push((owner_idx, entry, entry, next, watermark));
                            }
                            continue;
                        }
                        let binding = classification.copied().flatten();
                        let value = lookup(slot.node_id);
                        let ok = value.is_some_and(|value| builder.events_at(entry).iter().any(|event| matches!(event.effect,
                            SemanticEffect::ValueFlow {source, target, ..} if Some(source) == binding && target == value)
                            || matches!(event.effect, SemanticEffect::Assignment {target, value: source} if Some(source) == binding && target == value)));
                        let subject = value
                            .map(SemanticGapSubject::Value)
                            .unwrap_or(SemanticGapSubject::Point);
                        if !ok && !builder.has_gap(entry, subject, SemanticCapability::Values)? {
                            summary.lexical_read_misses += 1;
                            note_missing!((entry, subject, SemanticCapability::Values));
                        }
                    }
                    if entry != next {
                        reserve_vec(&mut pending, &mut temporary, builder)?;
                        pending.push((owner_idx, entry, entry, next, watermark));
                    }
                    current = Some(next);
                }
                if current != Some(segment.end) {
                    summary.evaluation_misses += 1;
                    note_missing!((
                        segment.start,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                    ));
                }
            }
            let normal_live = live(owner.consumer_point);
            if normal_live {
                let target = owner.expected_result;
                let subject = target
                    .map(SemanticGapSubject::Value)
                    .unwrap_or(SemanticGapSubject::Point);
                let existing =
                    builder.has_gap(owner.consumer_point, subject, SemanticCapability::Values)?;
                let mut result_reservation = builder.new_tracked_reservation();
                let mut result_sources = HashSet::<ValueId>::default();
                let (mut read, mut assign, mut write) = (false, false, false);
                for event in builder.events_at(owner.consumer_point) {
                    if session.cancellation().is_cancelled() {
                        return Err(ProcedureLoweringError::Cancelled(Box::new(
                            builder.prospective_work(),
                        )));
                    }
                    let source = match event.effect {
                        SemanticEffect::ValueFlow {
                            source,
                            target: destination,
                            ..
                        } if Some(destination) == target => Some(source),
                        SemanticEffect::Assignment {
                            target: destination,
                            value,
                        } if Some(destination) == target => Some(value),
                        _ => None,
                    };
                    if let Some(source) = source {
                        reserve_set(
                            &mut result_sources,
                            &source,
                            &mut result_reservation,
                            builder,
                        )?;
                        result_sources.insert(source);
                    }
                    if let Some((binding, result)) = owner.binding_update {
                        read |= matches!(event.effect, SemanticEffect::ValueFlow {source,target,..} if source == binding && target == result);
                        assign |= matches!(event.effect, SemanticEffect::Assignment {target,value} if target == binding && value == result);
                        write |= matches!(event.effect, SemanticEffect::ValueFlow {source,target,..} if source == result && target == binding);
                    }
                }
                for slot in owner
                    .segments
                    .iter()
                    .flatten()
                    .flat_map(|s| &self.slots[s.slots.clone()])
                    .filter(|s| s.derives_result)
                {
                    if session.cancellation().is_cancelled() {
                        return Err(ProcedureLoweringError::Cancelled(Box::new(
                            builder.prospective_work(),
                        )));
                    }
                    let ok = target.is_some()
                        && lookup(slot.node_id)
                            .is_some_and(|source| result_sources.contains(&source));
                    if !ok && !existing {
                        summary.result_misses += 1;
                        note_missing!((owner.consumer_point, subject, SemanticCapability::Values));
                    }
                }
                if owner.binding_update.is_some() && !(read && assign && write) && !existing {
                    summary.binding_update_misses += 1;
                    note_missing!((owner.consumer_point, subject, SemanticCapability::Values));
                }
                if let Some(next) = owner.continuation
                    && !normal_outgoing
                        .get(&owner.consumer_point)
                        .is_some_and(|v| !v.is_empty() && v.iter().all(|target| *target == next))
                    && !builder.has_gap(
                        owner.consumer_point,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                    )?
                {
                    summary.continuation_misses += 1;
                    note_missing!((
                        owner.consumer_point,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                    ));
                }
            }
            for abort in owner.required_aborts.iter().flatten() {
                if session.cancellation().is_cancelled() {
                    return Err(ProcedureLoweringError::Cancelled(Box::new(
                        builder.prospective_work(),
                    )));
                }
                if live(abort.point)
                    && !exceptional
                        .get(&abort.point)
                        .is_some_and(|unproven| !abort.require_unproven || *unproven)
                    && !builder.has_gap(
                        abort.point,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                    )?
                {
                    summary.abort_misses += 1;
                    note_missing!((
                        abort.point,
                        SemanticGapSubject::Point,
                        SemanticCapability::ExceptionalControlFlow,
                    ));
                }
            }
            if let Some(point) = owner.missing_abort
                && live(point)
            {
                summary.abort_misses += 1;
                note_missing!((
                    point,
                    SemanticGapSubject::Point,
                    SemanticCapability::ExceptionalControlFlow
                ));
            }
        }
        let mut visited = HashMap::default();
        let mut shortcut_visited = HashMap::default();
        while let Some((owner_idx, point, slot_entry, expected_next, watermark)) = pending.pop() {
            #[cfg(test)]
            {
                summary.traversal_pops += 1;
            }
            if session.cancellation().is_cancelled() {
                return Err(ProcedureLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if builder.events_at(point).iter().any(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::ProcedureReturn { .. } | SemanticEffect::Throw { .. }
                )
            }) || builder.has_gap(
                point,
                SemanticGapSubject::Point,
                SemanticCapability::NormalControlFlow,
            )? {
                continue;
            }
            let is_shortcut = owner_shortcut
                .get(&point)
                .is_some_and(|(other, _)| *other != owner_idx);
            let seen = if is_shortcut {
                &mut shortcut_visited
            } else {
                &mut visited
            };
            let boundary = (expected_next, watermark);
            if let Some(previous) = seen.get(&point) {
                if *previous != boundary {
                    summary.evaluation_misses += 1;
                    note_missing!((
                        point,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow
                    ));
                }
                continue;
            }
            reserve_map(seen, &point, &mut temporary, builder)?;
            seen.insert(point, boundary);
            let shortcut_target = if is_shortcut {
                owner_shortcut.get(&point).and_then(|(_, next)| *next)
            } else {
                None
            };
            if is_shortcut && shortcut_target.is_none() {
                continue;
            }
            let targets: &[ProgramPointId] = if let Some(target) = shortcut_target.as_ref() {
                std::slice::from_ref(target)
            } else {
                normal_outgoing.get(&point).map_or(&[], Vec::as_slice)
            };
            if targets.is_empty() {
                summary.evaluation_misses += 1;
                note_missing!((
                    point,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow
                ));
            }
            for &target in targets {
                if session.cancellation().is_cancelled() {
                    return Err(ProcedureLoweringError::Cancelled(Box::new(
                        builder.prospective_work(),
                    )));
                }
                if target == expected_next {
                    continue;
                }
                if target == slot_entry || target.index() >= watermark {
                    reserve_vec(&mut pending, &mut temporary, builder)?;
                    pending.push((owner_idx, target, slot_entry, expected_next, watermark));
                } else {
                    summary.evaluation_misses += 1;
                    note_missing!((
                        point,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow
                    ));
                }
            }
        }
        let mut emitted = HashSet::default();
        for (point, subject, capability) in missing {
            if session.cancellation().is_cancelled() {
                return Err(ProcedureLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            let key = (point, subject, capability);
            reserve_set(&mut emitted, &key, &mut temporary, builder)?;
            let inserted = emitted.insert(key);
            if inserted && !builder.has_gap(point, subject, capability)? {
                // A compound update may consume its result at this same
                // point. Publish the deferred unknown before that use, so a
                // downstream consumer cannot miss the incomplete result.
                let before = match (capability, subject) {
                    (SemanticCapability::Values, SemanticGapSubject::Value(value)) => {
                        builder.events_at(point).iter().position(|event| {
                            matches!(event.effect,
                            SemanticEffect::ValueFlow { source, .. } if source == value)
                                || matches!(event.effect,
                                SemanticEffect::Assignment { value: source, .. } if source == value)
                        })
                    }
                    _ => None,
                };
                let prior_events = builder.point_event_count(point);
                session.record_gap(
                    builder,
                    point,
                    subject,
                    capability,
                    SemanticGapKind::Unknown,
                    "source operand obligation is unrepresented",
                )?;
                if let Some(before) = before
                    && builder.point_event_count(point) > prior_events
                {
                    builder.move_last_gap_events_before(point, before, 1);
                }
                summary.gaps_emitted += 1;
                match capability {
                    SemanticCapability::Values => summary.value_gaps += 1,
                    SemanticCapability::NormalControlFlow => summary.normal_control_gaps += 1,
                    SemanticCapability::ExceptionalControlFlow => {
                        summary.exceptional_control_gaps += 1
                    }
                    _ => unreachable!("operand obligation capability"),
                }
            }
        }
        // No account state survives freezing the procedure.
        self.owners = Vec::new();
        self.slots = Vec::new();
        self.watched_lexical_nodes = HashSet::default();
        self.observed_lexical = HashMap::default();
        self.watched_nodes = HashSet::default();
        self.observed_work = HashMap::default();
        self.scratch = None;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::semantic::lowering::{ProcedureLoweringStart, finish_procedure_with};
    use crate::analyzer::semantic::{
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, EvidenceId, ProcedureId,
        ProcedureKind, ProcedureSemanticsParts, SemanticBudget, SemanticLocator, SemanticRole,
        SourceAnchor, SourceMappingId, SourcePosition, SourceSpan, WorkspaceMountId,
        WorkspaceRelativePath,
    };
    use brokk_bifrost_core::analyzer::model::{Language, LanguageDialect};
    use brokk_bifrost_core::cancellation::CancellationToken;

    fn start<'a>(
        budget: &SemanticBudget,
        cancel: &'a CancellationToken,
    ) -> ProcedureLoweringStart<'a> {
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0)
                .unwrap(),
        ])
        .unwrap();
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"operand-obligation-test"),
            WorkspaceRelativePath::new("fixture.py").unwrap(),
            LanguageDialect::Standard(Language::Python),
            declaration,
            SemanticRole::Procedure,
            anchor,
        );
        let parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator,
            ProcedureKind::Function,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        ProcedureLoweringSession::start(parts, budget, cancel).unwrap()
    }

    struct TestSegment {
        start: ProgramPointId,
        end: ProgramPointId,
        slots: Vec<OperandSlot>,
    }
    struct TestOwner {
        owner_entry: ProgramPointId,
        consumer_point: ProgramPointId,
        expected_result: Option<ValueId>,
        continuation: Option<ProgramPointId>,
        segments: Vec<TestSegment>,
        required_aborts: Vec<RequiredAbort>,
        missing_abort: Option<ProgramPointId>,
        binding_update: Option<(ValueId, ValueId)>,
    }
    impl OperandObligationAccount {
        fn enroll(
            &mut self,
            builder: &ProcedureCfgBuilder,
            owner: TestOwner,
        ) -> Result<(), ProcedureLoweringError> {
            self.begin_owner(
                builder,
                OperandOwner {
                    owner_entry: owner.owner_entry,
                    consumer_point: owner.consumer_point,
                    expected_result: owner.expected_result,
                    continuation: owner.continuation,
                    segments: [None, None],
                    required_aborts: [None, None],
                    missing_abort: owner.missing_abort,
                    binding_update: owner.binding_update,
                },
            )?;
            for segment in owner.segments {
                for slot in segment.slots {
                    self.push_slot(builder, slot)?;
                }
                self.end_segment(segment.start, segment.end);
            }
            for abort in owner.required_aborts {
                self.push_required_abort(abort);
            }
            Ok(())
        }
    }
    fn slot(node_id: usize) -> OperandSlot {
        OperandSlot {
            node_id,
            derives_result: false,
            requires_lexical_classification: false,
        }
    }
    fn owner(start: ProgramPointId, end: ProgramPointId) -> TestOwner {
        TestOwner {
            owner_entry: start,
            consumer_point: start,
            expected_result: None,
            continuation: Some(end),
            segments: vec![TestSegment {
                start,
                end,
                slots: vec![slot(42)],
            }],
            required_aborts: vec![],
            missing_abort: None,
            binding_update: None,
        }
    }

    #[test]
    fn operand_obligation_empty_is_noop() {
        let budget = SemanticBudget::default();
        let cancel = CancellationToken::default();
        let mut s = start(&budget, &cancel);
        let mut account = OperandObligationAccount::default();
        account
            .observe_expression_work(&s.builder, 42, s.entry, s.normal_exit)
            .unwrap();
        assert!(account.scratch.is_none());
        let reachable = vec![true; s.builder.point_count()];
        assert_eq!(
            account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap()
                .gaps_emitted,
            0
        );
        assert!(account.scratch.is_none());
    }

    #[test]
    fn operand_obligation_occurrences_are_isolated_and_gaps_coalesce_on_finish() {
        let budget = SemanticBudget::default();
        let cancel = CancellationToken::default();
        let mut s = start(&budget, &cancel);
        let metadata = s.session.metadata(s.entry).unwrap();
        let dead = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        s.session
            .add_edge(
                &mut s.builder,
                s.entry,
                s.normal_exit,
                ControlEdgeKind::Normal,
            )
            .unwrap();
        let mut account = OperandObligationAccount::default();
        account
            .enroll(&s.builder, owner(s.entry, s.normal_exit))
            .unwrap();
        account
            .enroll(&s.builder, owner(s.entry, s.normal_exit))
            .unwrap();
        account
            .enroll(&s.builder, owner(dead, s.normal_exit))
            .unwrap();
        account
            .observe_expression_work(&s.builder, 42, dead, s.normal_exit)
            .unwrap();
        let (parts, _) = finish_procedure_with(
            s.builder,
            s.entry,
            s.normal_exit,
            s.exceptional_exit,
            &cancel,
            |builder, reachable| {
                let summary = account.reconcile(builder, &mut s.session, reachable, |_| None)?;
                assert_eq!(summary.gaps_emitted, 1);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            parts
                .gaps
                .iter()
                .filter(|g| g.detail.contains("source operand obligation"))
                .count(),
            1
        );
    }

    #[test]
    fn operand_obligation_throwing_first_operand_does_not_require_dead_successor() {
        let budget = SemanticBudget::default();
        let cancel = CancellationToken::default();
        let mut s = start(&budget, &cancel);
        let metadata = s.session.metadata(s.entry).unwrap();
        let first = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let dead = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        s.session
            .add_edge(&mut s.builder, s.entry, first, ControlEdgeKind::Normal)
            .unwrap();
        s.session
            .append_effect(&mut s.builder, first, SemanticEffect::Throw { value: None })
            .unwrap();
        s.session
            .add_edge(
                &mut s.builder,
                first,
                s.exceptional_exit,
                ControlEdgeKind::Exceptional,
            )
            .unwrap();
        let mut account = OperandObligationAccount::default();
        let mut o = owner(s.entry, s.normal_exit);
        o.consumer_point = dead;
        o.continuation = None;
        o.segments[0].slots.push(slot(43));
        account.enroll(&s.builder, o).unwrap();
        account
            .observe_expression_work(&s.builder, 42, first, dead)
            .unwrap();
        let (_, _) = finish_procedure_with(
            s.builder,
            s.entry,
            s.normal_exit,
            s.exceptional_exit,
            &cancel,
            |builder, reachable| {
                assert_eq!(
                    account
                        .reconcile(builder, &mut s.session, reachable, |_| None)?
                        .gaps_emitted,
                    0
                );
                Ok(())
            },
        )
        .unwrap();
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21743: one live branch hid a dangling sibling operand path"
    )]
    fn operand_obligation_branch_sink_and_later_missing_slot_are_both_reported() {
        let budget = SemanticBudget::default();
        let cancel = CancellationToken::default();
        let mut s = start(&budget, &cancel);
        let metadata = s.session.metadata(s.entry).unwrap();
        let first = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let later = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let unrelated = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let mut outer = owner(s.entry, s.normal_exit);
        outer.consumer_point = s.normal_exit;
        outer.continuation = None;
        outer.segments[0].slots.push(slot(43));
        let mut account = OperandObligationAccount::default();
        account.enroll(&s.builder, outer).unwrap();
        account
            .observe_expression_work(&s.builder, 42, first, later)
            .unwrap();
        let good = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let nested = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let inner = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        let mut nested_owner = owner(nested, later);
        nested_owner.consumer_point = later;
        nested_owner.continuation = None;
        nested_owner.segments[0].slots[0] = slot(44);
        account.enroll(&s.builder, nested_owner).unwrap();
        account
            .observe_expression_work(&s.builder, 44, inner, later)
            .unwrap();
        let dangling = s
            .session
            .add_point(&mut s.builder, metadata, Vec::new())
            .unwrap();
        for (from, to) in [
            (s.entry, first),
            (first, good),
            (first, nested),
            (good, later),
            (nested, inner),
            (inner, dangling),
            (later, s.normal_exit),
        ] {
            s.session
                .add_edge(&mut s.builder, from, to, ControlEdgeKind::Normal)
                .unwrap();
        }
        let reachable = vec![true; s.builder.point_count()];
        let summary = account
            .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
            .unwrap();
        assert_eq!(summary.normal_control_gaps, 2);
        assert!(
            s.builder
                .has_gap(
                    dangling,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow
                )
                .unwrap()
        );
        assert!(
            !s.builder
                .has_gap(
                    unrelated,
                    SemanticGapSubject::Point,
                    SemanticCapability::NormalControlFlow
                )
                .unwrap()
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21743: unobserved lexical classification escaped verification"
    )]
    fn operand_obligation_missing_lexical_classification_fails_closed() {
        let budget = SemanticBudget::default();
        let cancel = CancellationToken::default();
        let mut s = start(&budget, &cancel);
        s.session
            .add_edge(
                &mut s.builder,
                s.entry,
                s.normal_exit,
                ControlEdgeKind::Normal,
            )
            .unwrap();
        let mut o = owner(s.entry, s.normal_exit);
        o.consumer_point = s.normal_exit;
        o.continuation = None;
        o.segments[0].slots[0].requires_lexical_classification = true;
        let mut account = OperandObligationAccount::default();
        account.enroll(&s.builder, o).unwrap();
        account
            .observe_expression_work(&s.builder, 42, s.entry, s.normal_exit)
            .unwrap();
        let reachable = vec![true; s.builder.point_count()];
        let summary = account
            .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
            .unwrap();
        assert_eq!(summary.lexical_read_misses, 1);
        assert_eq!(summary.value_gaps, 1);
    }

    #[test]
    fn operand_obligation_deep_nested_owners() {
        let budget = SemanticBudget::default();
        let cancel = CancellationToken::default();
        let mut s = start(&budget, &cancel);
        let metadata = s.session.metadata(s.entry).unwrap();
        let n = 1024;
        let mut account = OperandObligationAccount::default();
        let mut owner_entry = s.entry;
        let mut parent_end = s.normal_exit;
        for i in 0..n {
            let consumer = if i == 0 {
                s.normal_exit
            } else {
                s.session
                    .add_point(&mut s.builder, metadata, Vec::new())
                    .unwrap()
            };
            let child = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let mut o = owner(owner_entry, consumer);
            o.consumer_point = consumer;
            o.continuation = (i != 0).then_some(parent_end);
            o.segments[0].slots[0] = slot(i);
            account.enroll(&s.builder, o).unwrap();
            account
                .observe_expression_work(&s.builder, i, child, consumer)
                .unwrap();
            s.session
                .add_edge(&mut s.builder, owner_entry, child, ControlEdgeKind::Normal)
                .unwrap();
            if i != 0 {
                s.session
                    .add_edge(
                        &mut s.builder,
                        consumer,
                        parent_end,
                        ControlEdgeKind::Normal,
                    )
                    .unwrap();
            }
            owner_entry = child;
            parent_end = consumer;
        }
        s.session
            .add_edge(
                &mut s.builder,
                owner_entry,
                parent_end,
                ControlEdgeKind::Normal,
            )
            .unwrap();
        let reachable = vec![true; s.builder.point_count()];
        let summary = account
            .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
            .unwrap();
        assert_eq!(summary.owners_checked, n);
        assert_eq!(summary.gaps_emitted, 0);
        assert!(
            summary.traversal_pops <= 4 * n,
            "{}",
            summary.traversal_pops
        );
    }

    #[test]
    fn operand_obligation_slot_growth_refusal_and_cancel_release() {
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        let cancel = CancellationToken::default();
        let limit = 1024 * 1024;
        let memory = ExecutionMemoryBudget::new(limit, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut s = start(&budget, &cancel);
        let mut account = OperandObligationAccount::default();
        account
            .begin_owner(
                &s.builder,
                OperandOwner {
                    owner_entry: s.entry,
                    consumer_point: s.normal_exit,
                    expected_result: None,
                    continuation: None,
                    segments: [None, None],
                    required_aborts: [None, None],
                    missing_abort: None,
                    binding_update: None,
                },
            )
            .unwrap();
        let mut blocker = MemoryReservation::new(memory.clone());
        blocker.reserve(limit - memory.local_live_bytes()).unwrap();
        assert!(matches!(
            account.push_slot(&s.builder, slot(0)),
            Err(ProcedureLoweringError::Memory(..))
        ));
        assert!(account.slots.is_empty());
        drop(blocker);
        account.push_slot(&s.builder, slot(0)).unwrap();
        while account.slots.len() < account.slots.capacity() {
            let id = account.slots.len();
            account.push_slot(&s.builder, slot(id)).unwrap();
        }
        let cap = account.slots.capacity();
        let growth = vector_growth_bytes(std::mem::size_of::<OperandSlot>(), cap, cap) as usize;
        let old = capacity_bytes(std::mem::size_of::<OperandSlot>(), cap) as usize;
        let mut blocker = MemoryReservation::new(memory.clone());
        blocker
            .reserve(limit - memory.local_live_bytes() - (growth - old))
            .unwrap();
        assert!(matches!(
            account.push_slot(&s.builder, slot(cap)),
            Err(ProcedureLoweringError::Memory(..))
        ));
        assert_eq!(account.slots.capacity(), cap);
        drop(blocker);
        account.end_segment(s.entry, s.normal_exit);
        cancel.cancel();
        let reachable = vec![true; s.builder.point_count()];
        assert!(matches!(
            account.reconcile(&mut s.builder, &mut s.session, &reachable, |_| None),
            Err(ProcedureLoweringError::Cancelled(..))
        ));
        drop(account);
        drop(s);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#21743: normal paths bypassed an operand continuation")]
    fn operand_obligation_boundary_escapes_are_gaps() {
        for mode in 0..4 {
            let budget = SemanticBudget::default();
            let cancel = CancellationToken::default();
            let mut s = start(&budget, &cancel);
            let metadata = s.session.metadata(s.entry).unwrap();
            let first = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let next = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let outer = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let mut o = owner(s.entry, if mode >= 2 { next } else { s.normal_exit });
            o.consumer_point = if mode >= 2 { next } else { s.normal_exit };
            o.continuation = None;
            if mode == 1 {
                o.segments[0].slots.push(slot(43));
            }
            let mut account = OperandObligationAccount::default();
            account.enroll(&s.builder, o).unwrap();
            let expected = if mode >= 1 { next } else { s.normal_exit };
            account
                .observe_expression_work(&s.builder, 42, first, expected)
                .unwrap();
            let good = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            s.session
                .add_edge(&mut s.builder, s.entry, first, ControlEdgeKind::Normal)
                .unwrap();
            if mode == 0 {
                s.session
                    .add_edge(&mut s.builder, first, good, ControlEdgeKind::Normal)
                    .unwrap();
                s.session
                    .add_edge(&mut s.builder, good, expected, ControlEdgeKind::Normal)
                    .unwrap();
            }
            let target = match mode {
                0 => outer,
                1 => s.normal_exit,
                2 => s.normal_exit,
                _ => s.normal_exit,
            };
            s.session
                .add_edge(&mut s.builder, first, target, ControlEdgeKind::Normal)
                .unwrap();
            if mode == 1 {
                account
                    .observe_expression_work(&s.builder, 43, next, s.normal_exit)
                    .unwrap();
            }
            let mut reachable = vec![true; s.builder.point_count()];
            if mode == 1 {
                reachable[next.index()] = false;
            }
            let summary = account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap();
            assert!(summary.normal_control_gaps > 0, "mode {mode}");
            assert!(
                s.builder
                    .has_gap(
                        first,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow
                    )
                    .unwrap(),
                "mode {mode}"
            );
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21743: nested owner continuation escaped an outer operand boundary"
    )]
    fn operand_obligation_nested_owner_boundary() {
        for bypass in [false, true] {
            let budget = SemanticBudget::default();
            let cancel = CancellationToken::default();
            let mut s = start(&budget, &cancel);
            let meta = s.session.metadata(s.entry).unwrap();
            let entry = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let escaped = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let mut outer = owner(s.entry, s.normal_exit);
            outer.consumer_point = s.normal_exit;
            outer.continuation = None;
            let mut account = OperandObligationAccount::default();
            account.enroll(&s.builder, outer).unwrap();
            account
                .observe_expression_work(&s.builder, 42, entry, s.normal_exit)
                .unwrap();
            let nested = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let child = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let consumer = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let continuation = if bypass { escaped } else { s.normal_exit };
            let mut inner = owner(nested, consumer);
            inner.consumer_point = consumer;
            inner.continuation = Some(continuation);
            inner.segments[0].slots[0] = slot(43);
            account.enroll(&s.builder, inner).unwrap();
            account
                .observe_expression_work(&s.builder, 43, child, consumer)
                .unwrap();
            for (from, to) in [
                (s.entry, entry),
                (entry, nested),
                (nested, child),
                (child, consumer),
                (consumer, continuation),
            ] {
                s.session
                    .add_edge(&mut s.builder, from, to, ControlEdgeKind::Normal)
                    .unwrap();
            }
            let mut reachable = vec![true; s.builder.point_count()];
            if bypass {
                reachable[s.normal_exit.index()] = false;
            }
            let summary = account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap();
            assert_eq!(summary.normal_control_gaps > 0, bypass, "{bypass}");
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21743: handoff branches and shared interiors bypassed operand verification"
    )]
    fn operand_obligation_handoff_and_conflicting_boundary() {
        for mode in 0..4 {
            let budget = SemanticBudget::default();
            let cancel = CancellationToken::default();
            let mut s = start(&budget, &cancel);
            let meta = s.session.metadata(s.entry).unwrap();
            let first = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let second = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let bypass = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            let mut o = owner(s.entry, s.normal_exit);
            o.consumer_point = if mode == 2 { first } else { s.normal_exit };
            o.continuation = (mode == 2).then_some(s.normal_exit);
            if mode == 1 {
                o.segments[0].slots.clear();
            }
            if mode == 3 {
                o.segments[0].slots.push(slot(43));
            }
            let mut account = OperandObligationAccount::default();
            account.enroll(&s.builder, o).unwrap();
            if mode != 1 {
                account
                    .observe_expression_work(
                        &s.builder,
                        42,
                        first,
                        if mode == 3 { second } else { s.normal_exit },
                    )
                    .unwrap();
            }
            if mode == 3 {
                account
                    .observe_expression_work(&s.builder, 43, second, s.normal_exit)
                    .unwrap();
            }
            let shared = s
                .session
                .add_point(&mut s.builder, meta, Vec::new())
                .unwrap();
            for (from, to) in match mode {
                0 => vec![
                    (s.entry, first),
                    (s.entry, s.normal_exit),
                    (first, s.normal_exit),
                ],
                1 => vec![(s.entry, s.normal_exit), (s.entry, bypass)],
                2 => vec![(s.entry, first), (first, s.normal_exit), (first, bypass)],
                _ => vec![
                    (s.entry, first),
                    (first, shared),
                    (second, shared),
                    (shared, second),
                ],
            } {
                s.session
                    .add_edge(&mut s.builder, from, to, ControlEdgeKind::Normal)
                    .unwrap();
            }
            let reachable = vec![true; s.builder.point_count()];
            let summary = account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap();
            assert!(summary.normal_control_gaps > 0, "mode {mode}");
            let point = match mode {
                0 | 1 => s.entry,
                2 => first,
                _ => shared,
            };
            assert!(
                s.builder
                    .has_gap(
                        point,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow
                    )
                    .unwrap(),
                "mode {mode}"
            );
        }
    }

    #[test]
    fn operand_obligation_budget_refusal_propagates() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let cancel = CancellationToken::default();
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let s = start(&budget, &cancel);
        let baseline = memory.local_live_bytes();
        drop(s);
        let memory = ExecutionMemoryBudget::new(baseline, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory);
        let s = start(&budget, &cancel);
        let mut account = OperandObligationAccount::default();
        assert!(matches!(
            account.enroll(&s.builder, owner(s.entry, s.normal_exit)),
            Err(ProcedureLoweringError::Memory(..))
        ));
    }

    #[test]
    fn operand_obligation_scratch_refuses_before_growth_and_releases() {
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        let cancel = CancellationToken::default();
        let capacity = 1024 * 1024;
        let memory = ExecutionMemoryBudget::new(capacity, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut s = start(&budget, &cancel);
        let mut account = OperandObligationAccount::default();
        account
            .enroll(&s.builder, owner(s.entry, s.normal_exit))
            .unwrap();
        let mut blocker = MemoryReservation::new(memory.clone());
        blocker
            .reserve(capacity - memory.local_live_bytes())
            .unwrap();
        assert!(matches!(
            account.observe_expression_work(&s.builder, 42, s.entry, s.normal_exit),
            Err(ProcedureLoweringError::Memory(..))
        ));
        assert!(account.observed_work.is_empty());
        drop(blocker);
        account
            .observe_expression_work(&s.builder, 42, s.entry, s.normal_exit)
            .unwrap();
        let mut blocker = MemoryReservation::new(memory.clone());
        blocker
            .reserve(capacity - memory.local_live_bytes())
            .unwrap();
        let reachable = vec![true; s.builder.point_count()];
        assert!(matches!(
            account.reconcile(&mut s.builder, &mut s.session, &reachable, |_| None),
            Err(ProcedureLoweringError::Memory(..))
        ));
        assert_eq!(memory.local_live_bytes(), capacity);
        drop(blocker);
        drop(account);
        drop(s);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn operand_obligation_growth_admits_replacement_before_releasing_old_backing() {
        use brokk_bifrost_core::execution_memory_budget::{
            ExecutionMemoryBudget, MemoryReservation,
        };
        let cancel = CancellationToken::default();
        let memory = ExecutionMemoryBudget::new(1024 * 1024, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let s = start(&budget, &cancel);
        let mut reservation = s.builder.new_tracked_reservation();
        let mut values = Vec::<u64>::new();
        reserve_vec(&mut values, &mut reservation, &s.builder).unwrap();
        values.resize(values.capacity(), 0);
        let old = capacity_bytes(std::mem::size_of::<u64>(), values.capacity()) as usize;
        let growth =
            vector_growth_bytes(std::mem::size_of::<u64>(), values.len(), values.capacity())
                as usize;
        assert!(growth > old);
        let mut blocker = MemoryReservation::new(memory.clone());
        blocker
            .reserve(1024 * 1024 - memory.local_live_bytes() - (growth - old))
            .unwrap();
        let old_capacity = values.capacity();
        assert!(matches!(
            reserve_vec(&mut values, &mut reservation, &s.builder),
            Err(ProcedureLoweringError::Memory(..))
        ));
        assert_eq!(values.capacity(), old_capacity);
        drop(blocker);
        reserve_vec(&mut values, &mut reservation, &s.builder).unwrap();
        assert!(values.capacity() > old_capacity);
    }

    #[test]
    fn operand_obligation_detects_missing_slot_continuations() {
        for mode in 0..3 {
            let budget = SemanticBudget::default();
            let cancel = CancellationToken::default();
            let mut s = start(&budget, &cancel);
            let metadata = s.session.metadata(s.entry).unwrap();
            let first = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let next = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            s.session
                .add_edge(&mut s.builder, s.entry, first, ControlEdgeKind::Normal)
                .unwrap();
            let mut o = owner(s.entry, s.normal_exit);
            o.consumer_point = s.normal_exit;
            o.continuation = None;
            if mode == 2 {
                o.segments[0].slots.push(slot(43));
            }
            let mut account = OperandObligationAccount::default();
            account.enroll(&s.builder, o).unwrap();
            account
                .observe_expression_work(
                    &s.builder,
                    42,
                    first,
                    if mode == 2 { next } else { s.normal_exit },
                )
                .unwrap();
            let inner = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            if mode == 1 {
                s.session
                    .add_edge(&mut s.builder, first, inner, ControlEdgeKind::Normal)
                    .unwrap();
            }
            let mut reachable = vec![false; s.builder.point_count()];
            reachable[s.entry.index()] = true;
            reachable[first.index()] = true;
            reachable[inner.index()] = mode == 1;
            let summary = account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap();
            assert_eq!(summary.evaluation_misses, 1, "mode {mode}");
            assert_eq!(summary.normal_control_gaps, 1, "mode {mode}");
        }
    }

    #[test]
    fn operand_obligation_preserves_abrupt_and_diverging_operands() {
        for mode in 0..4 {
            let budget = SemanticBudget::default();
            let cancel = CancellationToken::default();
            let mut s = start(&budget, &cancel);
            let metadata = s.session.metadata(s.entry).unwrap();
            let first = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let next = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            s.session
                .add_edge(&mut s.builder, s.entry, first, ControlEdgeKind::Normal)
                .unwrap();
            if mode == 0 {
                s.session
                    .append_effect(&mut s.builder, first, SemanticEffect::Throw { value: None })
                    .unwrap();
            } else if mode == 1 {
                s.session
                    .append_effect(
                        &mut s.builder,
                        first,
                        SemanticEffect::ProcedureReturn { value: None },
                    )
                    .unwrap();
            }
            match mode {
                0 => s
                    .session
                    .add_edge(
                        &mut s.builder,
                        first,
                        s.exceptional_exit,
                        ControlEdgeKind::Exceptional,
                    )
                    .unwrap(),
                1 => s
                    .session
                    .add_edge(
                        &mut s.builder,
                        first,
                        s.normal_exit,
                        ControlEdgeKind::Normal,
                    )
                    .unwrap(),
                2 => s
                    .session
                    .add_edge(&mut s.builder, first, first, ControlEdgeKind::Normal)
                    .unwrap(),
                _ => s
                    .session
                    .record_gap(
                        &mut s.builder,
                        first,
                        SemanticGapSubject::Point,
                        SemanticCapability::NormalControlFlow,
                        SemanticGapKind::Unknown,
                        "existing gap",
                    )
                    .unwrap(),
            }
            let mut o = owner(s.entry, next);
            o.consumer_point = next;
            o.continuation = None;
            let mut account = OperandObligationAccount::default();
            account.enroll(&s.builder, o).unwrap();
            account
                .observe_expression_work(&s.builder, 42, first, next)
                .unwrap();
            let reachable = vec![true; s.builder.point_count()];
            let summary = account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap();
            assert_eq!(summary.gaps_emitted, 0, "mode {mode}");
        }
    }

    #[test]
    fn operand_obligation_exceptional_edge_does_not_hide_missing_normal_flow() {
        for is_throw in [false, true] {
            let budget = SemanticBudget::default();
            let cancel = CancellationToken::default();
            let mut s = start(&budget, &cancel);
            let metadata = s.session.metadata(s.entry).unwrap();
            let first = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            let next = s
                .session
                .add_point(&mut s.builder, metadata, Vec::new())
                .unwrap();
            s.session
                .add_edge(&mut s.builder, s.entry, first, ControlEdgeKind::Normal)
                .unwrap();
            if is_throw {
                s.session
                    .append_effect(&mut s.builder, first, SemanticEffect::Throw { value: None })
                    .unwrap();
            }
            s.session
                .add_edge(
                    &mut s.builder,
                    first,
                    s.exceptional_exit,
                    ControlEdgeKind::Exceptional,
                )
                .unwrap();
            let mut o = owner(s.entry, next);
            o.consumer_point = next;
            o.continuation = None;
            let mut account = OperandObligationAccount::default();
            account.enroll(&s.builder, o).unwrap();
            account
                .observe_expression_work(&s.builder, 42, first, next)
                .unwrap();
            let reachable = vec![true; s.builder.point_count()];
            let summary = account
                .reconcile(&mut s.builder, &mut s.session, &reachable, |_| None)
                .unwrap();
            assert_eq!(summary.normal_control_gaps, usize::from(!is_throw));
        }
    }
}
