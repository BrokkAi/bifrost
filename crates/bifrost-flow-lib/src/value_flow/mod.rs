//! Reusable value-flow providers and closure discovery.

pub mod discovery;
pub mod provider;

use brokk_bifrost_analysis::analyzer::semantic::{
    ProcedureSemantics, SemanticEffect, SemanticValueKind, SynchronizationPayload, ValueFlowKind,
    ValueId,
};
use brokk_bifrost_core::hash::{HashMap, HashSet};

pub use discovery::*;
pub use provider::*;
use std::collections::VecDeque;

/// Whether a language-defined edge is the writeback to its own addressed binding.
#[doc(hidden)]
pub fn is_self_addressed_writeback(
    semantics: &ProcedureSemantics,
    kind: ValueFlowKind,
    source: ValueId,
    target: ValueId,
    incoming: &mut Option<HashMap<ValueId, Vec<Option<ValueId>>>>,
) -> bool {
    let binding = |id| {
        semantics.value(id).is_some_and(|value| {
            matches!(
                value.kind,
                SemanticValueKind::Local
                    | SemanticValueKind::Parameter { .. }
                    | SemanticValueKind::Receiver { .. }
            )
        })
    };
    if kind != ValueFlowKind::LanguageDefined
        || !binding(target)
        || !semantics
            .value(source)
            .is_some_and(|value| value.kind == SemanticValueKind::Address)
    {
        return false;
    }
    let incoming = incoming.get_or_insert_with(|| {
        let mut incoming = HashMap::<ValueId, Vec<Option<ValueId>>>::default();
        // The semantic definition census also includes implicit allocation and
        // call results, including exceptional and multi-result calls.
        for value in semantics.allocations().iter().map(|row| row.result).chain(
            semantics
                .call_sites()
                .iter()
                .flat_map(|call| call.normal_result_values().chain(call.thrown)),
        ) {
            incoming.entry(value).or_default().push(None);
        }
        for point in semantics.points() {
            for event in &point.events {
                let (dest, pred) = match event.effect {
                    SemanticEffect::Assignment { target, value } => (target, Some(value)),
                    SemanticEffect::ValueFlow {
                        kind,
                        source,
                        target,
                    } => (
                        target,
                        matches!(
                            kind,
                            ValueFlowKind::AddressOf
                                | ValueFlowKind::Local
                                | ValueFlowKind::Parameter
                                | ValueFlowKind::Receiver
                        )
                        .then_some(source),
                    ),
                    SemanticEffect::MemoryLoad { result, .. }
                    | SemanticEffect::CallableCreation { result, .. }
                    | SemanticEffect::CallableReference { result, .. } => (result, None),
                    SemanticEffect::Synchronization {
                        payload: Some(SynchronizationPayload::Receive { result }),
                        ..
                    } => (result, None),
                    SemanticEffect::AsyncResume {
                        result: Some(result),
                        ..
                    } => (result, None),
                    SemanticEffect::AggregateInitializer { aggregate, .. } => (aggregate, None),
                    _ => continue,
                };
                incoming.entry(dest).or_default().push(pred);
            }
        }
        incoming
    });
    let mut active = HashSet::default();
    let mut done = HashSet::default();
    let mut stack = vec![(source, false)];
    let mut found = false;
    while let Some((value, leaving)) = stack.pop() {
        if leaving {
            active.remove(&value);
            done.insert(value);
            continue;
        }
        if binding(value) {
            if value != target {
                return false;
            }
            found = true;
            continue;
        }
        if done.contains(&value) {
            continue;
        }
        if !active.insert(value) {
            return false;
        }
        if !semantics.value(value).is_some_and(|v| {
            matches!(
                v.kind,
                SemanticValueKind::Temporary | SemanticValueKind::Address
            )
        }) {
            return false;
        }
        let Some(preds) = incoming.get(&value).filter(|preds| !preds.is_empty()) else {
            return false;
        };
        stack.push((value, true));
        for pred in preds {
            let Some(pred) = pred else {
                return false;
            };
            stack.push((*pred, false));
        }
    }
    found
}

/// Request-local classification of self-addressed writeback edges.
#[doc(hidden)]
#[derive(Default)]
pub struct SelfAddressedWritebacks {
    excluded: std::cell::OnceCell<HashSet<(ValueId, ValueId)>>,
}

impl SelfAddressedWritebacks {
    fn contains(&self, semantics: &ProcedureSemantics, source: ValueId, target: ValueId) -> bool {
        self.excluded
            .get_or_init(|| {
                let mut incoming = None;
                let mut excluded = HashSet::default();
                for point in semantics.points() {
                    for event in &point.events {
                        if let SemanticEffect::ValueFlow {
                            kind,
                            source,
                            target,
                        } = event.effect
                            && is_self_addressed_writeback(
                                semantics,
                                kind,
                                source,
                                target,
                                &mut incoming,
                            )
                        {
                            excluded.insert((source, target));
                        }
                    }
                }
                excluded
            })
            .contains(&(source, target))
    }
}

/// Follow structured assignments and value-flow relations from a set of
/// values. The closure is local to one procedure and one caller query.
#[doc(hidden)]
pub fn identity_alias_closure(
    semantics: &ProcedureSemantics,
    seeds: &HashSet<ValueId>,
) -> HashSet<ValueId> {
    identity_alias_closure_with_writebacks(semantics, seeds, &SelfAddressedWritebacks::default())
}

#[doc(hidden)]
pub fn identity_alias_closure_with_writebacks(
    semantics: &ProcedureSemantics,
    seeds: &HashSet<ValueId>,
    writebacks: &SelfAddressedWritebacks,
) -> HashSet<ValueId> {
    let mut successors = HashMap::<ValueId, Vec<ValueId>>::default();
    for point in semantics.points() {
        for event in &point.events {
            let (source, target) = match event.effect {
                SemanticEffect::Assignment { target, value } => (value, target),
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => {
                    if kind == ValueFlowKind::LanguageDefined
                        && semantics
                            .value(source)
                            .is_some_and(|v| v.kind == SemanticValueKind::Address)
                        && semantics.value(target).is_some_and(|v| {
                            matches!(
                                v.kind,
                                SemanticValueKind::Local
                                    | SemanticValueKind::Parameter { .. }
                                    | SemanticValueKind::Receiver { .. }
                            )
                        })
                        && writebacks.contains(semantics, source, target)
                    {
                        continue;
                    }
                    (source, target)
                }
                _ => continue,
            };
            successors.entry(source).or_default().push(target);
        }
    }
    let mut aliases = seeds.clone();
    let mut pending = seeds.iter().copied().collect::<VecDeque<_>>();
    while let Some(source) = pending.pop_front() {
        for target in successors.get(&source).into_iter().flatten() {
            if aliases.insert(*target) {
                pending.push_back(*target);
            }
        }
    }
    aliases
}

pub mod plan;
pub use brokk_bifrost_flow_api::value_flow::model::*;
pub use brokk_bifrost_flow_api::value_flow::{model, selected_entry::SelectedSourceEntryView};
pub use plan::*;

pub mod result;
pub use result::ValueFlowSummaryResult;
enum SinkMeetingOutcome<'result, Meeting> {
    Reached(Box<[&'result Meeting]>),
    NotReached,
    Inconclusive,
}

fn sink_meeting_outcome<'result, Meeting>(
    meetings: &'result [Meeting],
    sink: ValueFlowSinkId,
    complete: bool,
    meeting_sink: impl Fn(&Meeting) -> ValueFlowSinkId,
) -> SinkMeetingOutcome<'result, Meeting> {
    let meetings = meetings
        .iter()
        .filter(|meeting| meeting_sink(meeting) == sink)
        .collect::<Vec<_>>();
    if !meetings.is_empty() {
        SinkMeetingOutcome::Reached(meetings.into_boxed_slice())
    } else if complete {
        SinkMeetingOutcome::NotReached
    } else {
        SinkMeetingOutcome::Inconclusive
    }
}
