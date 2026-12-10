//! Proof that a loop region cannot change what one path reports.
//!
//! `path_parts` reports every loop that can reach the event as open
//! cross-iteration state, because it never unrolls. This module proves, for
//! one region and one path, that every fact the row reports is independent of
//! the iteration count, so the open can be dropped. The proof fails closed:
//! anything the value maps do not model counts as carried state.

use super::analysis::*;
use super::traverse::{LocalPath, RowBuilder};
use crate::analyzer::semantic::cfg_algorithms::{LoopEntryStructure, location_value_uses};
use crate::analyzer::semantic::{
    ControlEdge, ControlEdgeId, ControlEdgeKind, ProgramPointId, SemanticEffect, SemanticValueKind,
    ValueFlowKind, ValueId,
};
use std::collections::HashSet;

/// Ceiling on the value-provenance worklist of one carried-state query.
const MAX_CARRIED_VALUES: usize = 4096;

/// One reported guard and the values it reads.
#[derive(Debug, Clone)]
pub(super) struct GuardRead {
    pub(super) point: ProgramPointId,
    pub(super) edge: ControlEdgeId,
    pub(super) values: Vec<ValueId>,
    /// The guard's reads are not modeled by the value maps, so they cannot be
    /// proven independent of the region.
    pub(super) unknown: bool,
}

impl<'a, 'p> RowBuilder<'a, 'p> {
    /// The values `event_index` reads, each with the point at which it is read,
    /// and whether its read set is fully modeled.
    ///
    /// A call reads its receiver and arguments at the call's point; a write
    /// reads its target, its location's address operands and its value; a
    /// return or throw reads its value. A write whose structured location
    /// cannot be resolved reads an unknown set.
    pub(super) fn event_read_values(
        &self,
        event_index: usize,
    ) -> (Vec<(ProgramPointId, ValueId)>, bool) {
        let analysis = self.analysis;
        let event = &analysis.events[event_index];
        // A synthetic body-end exit has no producer effect. Its payload may
        // depend on loop state, so keep the cross-iteration proof open.
        if event.fallthrough {
            return (Vec::new(), true);
        }
        let mut values = Vec::new();
        let mut unknown = false;
        if let Some(call_id) = event.call_site {
            let call = analysis
                .sem
                .call_site(call_id)
                .expect("call events own their call sites");
            if let Some(receiver) = call.receiver {
                values.push((call.point, receiver));
            }
            values.extend(
                call.arguments
                    .iter()
                    .map(|argument| (call.point, argument.value)),
            );
            return (values, unknown);
        }
        let point = analysis
            .sem
            .point(event.point)
            .expect("events own their points");
        let effect = point
            .events
            .get(event.index)
            .expect("events own their effect index");
        match effect.effect {
            SemanticEffect::Assignment { target, value } => {
                values.push((event.point, target));
                values.push((event.point, value));
            }
            SemanticEffect::MemoryStore {
                location, value, ..
            } => {
                values.push((event.point, value));
                if analysis.sem.memory_location(location).is_none() {
                    unknown = true;
                } else {
                    let mut location_values = Vec::new();
                    location_value_uses(analysis.sem, location, &mut location_values);
                    values.extend(
                        location_values
                            .into_iter()
                            .map(|value| (event.point, value)),
                    );
                }
            }
            SemanticEffect::ProcedureReturn { value: Some(value) }
            | SemanticEffect::Throw { value: Some(value) } => values.push((event.point, value)),
            _ => {}
        }
        (values, unknown)
    }

    /// Whether the cross-iteration history of `region` is irrelevant to the
    /// row about `event_index` on `path`.
    ///
    /// The caller has already established that the region is reachable from
    /// the entry and can reach the event. The proof only ever returns `true`
    /// when the region contains no event a run that iterates would report as a
    /// prior, every reported guard and event operand is independent of the
    /// region's carried state, the region's only entry lies on the path, and
    /// the path leaves the region exactly once.
    pub(super) fn loop_history_irrelevant(
        &self,
        region_index: usize,
        event_index: usize,
        path: &LocalPath,
        guards: &[GuardRead],
        event_reads: &[(ProgramPointId, ValueId)],
        event_reads_unknown: bool,
    ) -> bool {
        let analysis = self.analysis;
        let sem = analysis.sem;
        let event = &analysis.events[event_index];
        let region = &analysis.regions.regions[region_index];
        let in_region =
            |point: ProgramPointId| analysis.region_of[point.index()] == Some(region_index);

        // A path that never enters the region cannot run its body: the loop is
        // irrelevant on this path whatever the body does. A folded decision is
        // one row over several member routes, though, and an arm of it can run
        // the region's body on the skeleton's behalf. When any fold interior
        // holds a region member, the skeleton alone does not show how many
        // iterations the family's routes ran, so the proof fails closed.
        if !path.points.iter().any(|point| in_region(*point)) {
            let folded = path.folds.iter().any(|fold| {
                in_region(fold.branch) || fold.region.interior.iter().any(|point| in_region(*point))
            });
            return !folded;
        }
        // An event inside the region is executed again by a later iteration.
        if in_region(event.point) {
            return false;
        }
        if analysis.reaching_skipped.is_some() {
            return false;
        }
        // A region with no canonical single entry has no single header whose
        // exit condition leaves the loop.
        if region.entry_structure != LoopEntryStructure::Single {
            return false;
        }
        let header = region.entries[0];
        let first = path
            .points
            .iter()
            .position(|point| in_region(*point))
            .expect("the path enters the region");
        let last = path
            .points
            .iter()
            .rposition(|point| in_region(*point))
            .expect("the path enters the region");
        // The path enters at the region's entry and stays inside until it
        // leaves once; a path that left and re-entered is not proven.
        if path.points[first] != header
            || path.points[first..=last]
                .iter()
                .any(|point| !in_region(*point))
        {
            return false;
        }
        // A collapsed branch records a point without an edge, so `edges` is
        // not index-aligned with `points`. Find the edge that leaves the last
        // region point for outside the region; without one the path's exit is
        // not represented and the open stays.
        let last_point = path.points[last];
        let Some((exit_edge, exit)) = path.edges.iter().find_map(|edge_id| {
            let edge = sem.control_edge(*edge_id)?;
            (edge.source_point == last_point && !in_region(edge.target_point))
                .then_some((*edge_id, edge))
        }) else {
            return false;
        };

        // Any call (including a non-trivial drop), memory or pointer write,
        // synchronization, interference or await in the region can change the
        // state a later iteration carries. A semantic gap counts like a call:
        // Python truth testing (`while obj`) records a `Calls` gap at its
        // decision because `__bool__` or `__len__` may run, and the exit guard
        // exemption would otherwise hide it.
        let effects = analysis.region_effects[region_index];
        if effects.has_call
            || effects.has_gap
            || effects.has_memory_write
            || effects.has_async_suspend
        {
            return false;
        }

        // The enumerated path skips the loop body on its immediate-exit route,
        // but a run that iterates would report the body's classified events as
        // priors. `prior_event_indexes` reports every event on a path point,
        // regardless of the query's event kind, so any event at a region member
        // is such a prior.
        if region
            .members
            .iter()
            .any(|member| !analysis.point_events[member.index()].is_empty())
        {
            return false;
        }
        if event_reads_unknown {
            return false;
        }

        // The loop's own exit condition is the one guard whose polarity leaving
        // the loop forces. Every other guard must read only values the region
        // cannot carry. A `break` or `return` route forces no condition
        // polarity, so its guard reads carried values like any other guard.
        let exit_is_loop_condition = self.is_loop_exit_condition(region_index, exit_edge, exit);
        if effects.has_assignment {
            for guard in guards {
                if exit_is_loop_condition && guard.edge == exit_edge {
                    continue;
                }
                if guard.unknown {
                    return false;
                }
                for &value in &guard.values {
                    if self.value_carried_by_region(value, guard.point, region_index) {
                        return false;
                    }
                }
            }
            for &(point, value) in event_reads {
                if self.value_carried_by_region(value, point, region_index) {
                    return false;
                }
            }
        } else {
            // No binding is defined in the region, so no value read there can
            // carry region state.
            if guards
                .iter()
                .any(|guard| guard.unknown && !(exit_is_loop_condition && guard.edge == exit_edge))
            {
                return false;
            }
        }

        // An acquisition, release, move, reassignment or scope end in the
        // region changes the held values the row reports.
        !region.members.iter().any(|member| {
            self.held
                .changes_at(*member, |call| self.may_hold_guard(call))
        })
    }

    /// Whether `edge` is a loop condition's false arm whose true arm stays in
    /// the region, so leaving the loop through it proves the condition false.
    ///
    /// The region entry is not necessarily the condition point: lowering may
    /// place a loop-entry point before the test. Polarity comes from the
    /// sibling arm staying inside the region, not from the entry identity. A
    /// `break`, `return` or `?` route leaves on a different edge and gets no
    /// such exemption.
    fn is_loop_exit_condition(
        &self,
        region_index: usize,
        edge_id: ControlEdgeId,
        edge: &ControlEdge,
    ) -> bool {
        let analysis = self.analysis;
        if edge.kind != ControlEdgeKind::ConditionalFalse {
            return false;
        }
        let Some((guard_id, polarity)) = analysis.guard_edges.get(&edge_id) else {
            return false;
        };
        if *polarity {
            return false;
        }
        let Some(fact) = analysis.sem.guard_fact(*guard_id) else {
            return false;
        };
        if analysis.region_of[fact.point.index()] != Some(region_index) {
            return false;
        }
        // The other arm must continue the loop; otherwise the edge is not the
        // loop condition's exit.
        fact.true_edge
            .and_then(|true_edge| analysis.sem.control_edge(true_edge))
            .is_some_and(|true_edge| {
                analysis.region_of[true_edge.target_point.index()] == Some(region_index)
            })
    }

    /// Whether `value`, read at `point`, may carry state produced in
    /// `region_index`.
    ///
    /// A value is carried when a reaching definition of it lies in the region,
    /// when it flows from or is computed from a carried value, or when the
    /// value maps do not model it. Parameter boundary definitions do not carry
    /// region state. Compile-time constants never carry state.
    fn value_carried_by_region(
        &self,
        value: ValueId,
        point: ProgramPointId,
        region_index: usize,
    ) -> bool {
        let analysis = self.analysis;
        let in_region =
            |point: ProgramPointId| analysis.region_of[point.index()] == Some(region_index);
        let mut visited: HashSet<(ValueId, ProgramPointId)> = HashSet::default();
        let mut pending = vec![(value, point)];
        while let Some((value, point)) = pending.pop() {
            if visited.len() >= MAX_CARRIED_VALUES {
                return true;
            }
            if !visited.insert((value, point)) {
                continue;
            }
            let Some(row) = analysis.sem.value(value) else {
                return true;
            };
            if is_constant_value(&row.kind) {
                continue;
            }
            if is_binding(analysis.sem, value) {
                let definitions = analysis.reaching_definitions_at(point, value);
                // A binding with no reaching definition: nothing proves what
                // it holds, so it counts as carried.
                if definitions.is_empty() {
                    return true;
                }
                for definition in definitions {
                    let Some(definition_value) = definition.value else {
                        // A parameter or receiver boundary definition.
                        continue;
                    };
                    if in_region(definition.point) {
                        return true;
                    }
                    pending.push((definition_value, definition.point));
                }
                continue;
            }
            if let Some(sources) = analysis.flow_sources.get(&value) {
                // Follow every arm of every flow kind this proof models: a
                // constant arm must not hide a carried one, and an assignment
                // flow is followed like any other local one. A value whose
                // entry holds only kinds it does not model falls through to
                // the maps below, and stays carried unless one explains it;
                // an entry with no source at all is carried.
                if sources.is_empty() {
                    return true;
                }
                let mut followed = false;
                for (source, kind) in sources {
                    if matches!(
                        kind,
                        ValueFlowKind::Local
                            | ValueFlowKind::Parameter
                            | ValueFlowKind::Transfer(_)
                            | ValueFlowKind::OwnershipUnknown
                    ) {
                        pending.push((*source, point));
                        followed = true;
                    }
                }
                if followed {
                    continue;
                }
            }
            if let Some(base) = analysis.load_base.get(&value) {
                pending.push((*base, point));
                continue;
            }
            if let Some(call_id) = analysis.call_of_result.get(&value) {
                let Some(call) = analysis.sem.call_site(*call_id) else {
                    return true;
                };
                if in_region(call.point) {
                    return true;
                }
                if let Some(receiver) = call.receiver {
                    pending.push((receiver, call.point));
                }
                for argument in call.arguments.iter() {
                    pending.push((argument.value, call.point));
                }
                continue;
            }
            // A value kind the maps do not model: carried.
            return true;
        }
        false
    }
}

fn is_constant_value(kind: &SemanticValueKind) -> bool {
    matches!(
        kind,
        SemanticValueKind::Null
            | SemanticValueKind::Boolean(_)
            | SemanticValueKind::UnsignedInteger(_)
            | SemanticValueKind::SignedInteger(_)
            | SemanticValueKind::FloatingPoint { .. }
            | SemanticValueKind::Constant
            | SemanticValueKind::ConstantString(_)
    )
}
