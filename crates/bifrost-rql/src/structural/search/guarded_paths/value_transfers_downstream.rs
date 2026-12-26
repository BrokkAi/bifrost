//! Downstream value-transfer rows at locally witnessed ports.

use super::exit_run::ExitRun;
use super::traverse::{PathParts, PointTarget, WitnessTarget};
use super::value_transfers::{FrontierAt, push_open_at, push_row_identity, row_bytes};
use super::value_transfers_downstream_interproc::{
    Ambient, Discovery, enter_callees, finish_open, finish_reserved_stop,
};
use super::*;
use crate::analyzer::semantic::LengthDelimitedDigest;
use brokk_bifrost_rql_api::structural::results::{
    ContractPlace, ContractPort, ValueTransferEndpoint, ValueTransferEndpointKind,
    ValueTransferProof, ValueTransferSelectedPort, ValueTransferSelectedPortKind,
    ValueTransferStep,
};

/// Operand evidence captured while the procedure semantics are resident.
struct PortOperand {
    kind: ValueTransferSelectedPortKind,
    written: Option<String>,
    site: Option<GuardedPathSiteRef>,
    /// The bytes `site` names; an argument row's evidence hash covers them,
    /// not the whole call.
    span: Option<std::ops::Range<usize>>,
    callee: Option<GuardedPathSiteRef>,
    ordinal: Option<u32>,
    /// The call whose actual this operand is, for an argument port.
    call: Option<crate::analyzer::semantic::CallSiteId>,
}

type PortOperands = HashMap<(u32, u32), Vec<PortOperand>>;

#[cfg(test)]
thread_local! {
    static TRANSFER_LIMIT_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    static LOCAL_WALKS_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LOCAL_PROJECTIONS_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LOCAL_WORK_LIMIT_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    static INVENTORY_FOR_TEST: std::cell::RefCell<Vec<(ValueTransferSelectedPortKind, Option<CodeQueryRange>)>> = const { std::cell::RefCell::new(Vec::new()) };
    static REACH_TABLES_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static REPLAY_CUT_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CANCEL_REVERSE_FOR_TEST: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static RAISE_ARGUMENTS_FOR_TEST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn trace_transfer_cap() -> usize {
    #[cfg(test)]
    let cap = TRANSFER_LIMIT_FOR_TEST.with(|limit| limit.get().min(super::payload::TRANSFER_CAP));
    #[cfg(not(test))]
    let cap = super::payload::TRANSFER_CAP;
    cap
}

/// The witness work one downstream walk may spend, shared by the seed's
/// projection and every callee projection it enters.
pub(super) fn work_limit(cap: usize) -> usize {
    let limit = cap.saturating_mul(1024).saturating_add(4096).min(50_000);
    #[cfg(test)]
    let limit = LOCAL_WORK_LIMIT_FOR_TEST.with(|test| limit.min(test.get()));
    limit
}

/// The budget frontier the seed witness work tail attaches to every row it
/// keeps. The walk stops a pending call at the same frontier when the seed's
/// work cut halts it before that call is entered, so one stop is one frontier.
pub(super) fn downstream_work_stop() -> (GuardedPathOpenKind, String) {
    (
        GuardedPathOpenKind::BudgetExceeded,
        "downstream witness work limit".to_owned(),
    )
}

/// The work already spent against `work_limit`, carried from one projection
/// into the next so a walk through callees has one meter.
#[derive(Clone, Copy)]
pub(super) struct LocalMeter {
    pub(super) states: usize,
    pub(super) replay_steps: usize,
}

struct LocalSource {
    source: super::consumers::Source,
    selected: ValueTransferSelectedPort,
    endpoint: ValueTransferEndpoint,
    /// Why the port is reported open at its own route instead of traced.
    open: Option<&'static str>,
    /// The bytes `selected.site` names. They give the row its evidence hash,
    /// so the row's range and hash can never describe different text.
    span: Option<std::ops::Range<usize>>,
}

fn local_sources(
    builder: &super::traverse::RowBuilder<'_, '_>,
    port: ValueTransferPort,
    only: Option<&ContractPort>,
    result_of: Option<crate::analyzer::semantic::CallSiteId>,
    index: &super::consumers::ConsumerIndex,
) -> Option<Vec<LocalSource>> {
    use super::consumers::Source;
    use crate::analyzer::semantic::MemoryLocationKind;
    let analysis = builder.analysis;
    let deferred_body = analysis.sem.gaps().iter().any(|gap| {
        matches!(
            gap.subject,
            crate::analyzer::semantic::SemanticGapSubject::FutureConstruction
        )
    });
    // One inventory for both directions: the formals and the receiver come
    // from the shared input inventory, the writes from the shared write events.
    let inputs = if port == ValueTransferPort::Input {
        super::payload::input_ports(builder)
    } else {
        Vec::new()
    };
    let sources: Vec<Source> = if let Some(call) = result_of {
        // The walk checked that the result can be traced before it asked.
        super::consumers::call_result_source(analysis.sem, call)
            .into_iter()
            // A call that never runs or never returns has no live route to
            // witness its result.
            .filter(|source| match source {
                Source::LocalWrite { occurrence, .. } | Source::MemoryWrite { occurrence, .. } => {
                    analysis.control.live(occurrence.point)
                }
                Source::Input { .. } => true,
            })
            .collect()
    } else if port == ValueTransferPort::Input {
        inputs
            .iter()
            // A callee entered through one actual starts at the one formal
            // that actual binds; a position that depends on cfg is no formal.
            .filter(|input| {
                only.is_none_or(|only| {
                    !input.cfg_dependent
                        && *only
                            == match input.formal {
                                Some(index) => ContractPort::Formal { index },
                                None => ContractPort::Receiver,
                            }
                })
            })
            .map(|input| Source::Input { value: input.value })
            .collect()
    } else {
        super::consumers::write_sources(analysis, builder.cancellation)?
    };
    assert!(
        only.is_none() || port == ValueTransferPort::Input,
        "only an input port starts at a selected formal"
    );
    let sources = sources
        .into_iter()
        .take_while(|_| !builder.cancellation.is_cancelled())
        .map(|source| {
            let mut open = None;
            let (value, mapping, kind, endpoint_kind, place, ordinal) = match source {
                Source::Input { value } => {
                    let input = inputs
                        .iter()
                        .find(|input| input.value == value)
                        .expect("an input source names an inventory port");
                    // Every disposition of the inventory port, no wildcard.
                    open = match (input.cfg_dependent, input.pattern) {
                        (true, _) => Some("cfg_dependent_formal"),
                        (false, true) => Some("pattern_parameter"),
                        // The body of an async procedure runs in the future it
                        // returns, so no consumer of a formal is in this IR.
                        (false, false) if deferred_body => Some("async_body_flow_open"),
                        (false, false) => None,
                    };
                    let semantic = analysis
                        .sem
                        .value(value)
                        .expect("an inventory port is a semantic value");
                    (
                        value,
                        semantic.source,
                        if input.receiver_declaration {
                            ValueTransferSelectedPortKind::ReceiverFormal
                        } else {
                            ValueTransferSelectedPortKind::Formal
                        },
                        ValueTransferEndpointKind::Formal,
                        (!input.cfg_dependent).then(|| ContractPlace {
                            port: match input.formal {
                                Some(index) => ContractPort::Formal { index },
                                None => ContractPort::Receiver,
                            },
                            path: Vec::new(),
                        }),
                        input.formal,
                    )
                }
                Source::LocalWrite {
                    occurrence, value, ..
                } => {
                    let event = &analysis
                        .sem
                        .point(occurrence.point)
                        .expect("a write source is a program point")
                        .events[occurrence.effect];
                    (
                        value,
                        event.source,
                        ValueTransferSelectedPortKind::WriteLocal,
                        ValueTransferEndpointKind::Assigned,
                        None,
                        None,
                    )
                }
                Source::MemoryWrite {
                    occurrence,
                    location,
                    value,
                } => {
                    let event = &analysis
                        .sem
                        .point(occurrence.point)
                        .expect("a write source is a program point")
                        .events[occurrence.effect];
                    let place = builder
                        .payload
                        .as_ref()
                        .and_then(|context| {
                            super::state_effects::place_of_field(
                                analysis,
                                context,
                                location,
                                Some(event.source),
                                occurrence.point,
                            )
                            .ok()
                        })
                        .filter(|_| index.named_field_path(location))
                        .map(|place| place.wire());
                    let location = analysis
                        .sem
                        .memory_location(location)
                        .expect("a stored location exists");
                    let kind = match &location.kind {
                        MemoryLocationKind::Field { .. } | MemoryLocationKind::Property { .. } => {
                            ValueTransferSelectedPortKind::WriteField
                        }
                        MemoryLocationKind::Index { .. } => {
                            ValueTransferSelectedPortKind::WriteIndex
                        }
                        MemoryLocationKind::Static { .. }
                        | MemoryLocationKind::Dereference { .. }
                        | MemoryLocationKind::LexicalCell { .. }
                        | MemoryLocationKind::Capture { .. } => {
                            ValueTransferSelectedPortKind::WriteField
                        }
                    };
                    (
                        value,
                        event.source,
                        kind,
                        ValueTransferEndpointKind::Stored,
                        place,
                        None,
                    )
                }
            };
            // A destructuring or by-reference binder is the port the pattern
            // names: its own identifier, not the whole declaration.
            let binder = match source {
                Source::LocalWrite {
                    binding,
                    ambiguous_pattern: true,
                    ..
                } => analysis.sem.value(binding).and_then(|binding| {
                    let name = analysis.text_of(binding.source)?.to_owned();
                    super::events::let_pattern_binder(analysis, &analysis.span_of(mapping), &name)
                }),
                _ => None,
            };
            let (site, span) = if let Some(binder) = binder.clone() {
                (
                    Some(GuardedPathSiteRef {
                        file: builder.path_string(),
                        range: Some(builder.range_of(&binder)),
                        call_site_id: None,
                        ast_id: None,
                        snippet: None,
                    }),
                    Some(binder),
                )
            } else if analysis::mapping_is_synthetic(analysis.sem, mapping) {
                (None, None)
            } else {
                (
                    Some(builder.site_ref(mapping, None)),
                    Some(analysis.span_of(mapping)),
                )
            };
            let written = binder
                .and_then(|binder| {
                    analysis
                        .procedure
                        .source_text()
                        .get(binder)
                        .map(super::traverse::clip)
                })
                .or_else(|| {
                    analysis
                        .sem
                        .value(value)
                        .and_then(|value| {
                            (!analysis::mapping_is_synthetic(analysis.sem, value.source))
                                .then(|| builder.site_ref(value.source, None))
                        })
                        .and_then(|site| site.snippet)
                })
                .unwrap_or_else(|| "<unknown>".to_owned());
            let selected = ValueTransferSelectedPort {
                kind,
                site: site.clone(),
                written_operand: written.clone(),
                place: place.clone(),
                callee: None,
                ordinal,
            };
            let endpoint = ValueTransferEndpoint {
                kind: endpoint_kind,
                site,
                written_operand: Some(written),
                place,
                callee: None,
                ordinal,
                depth_boundary: false,
                open_index: None,
            };
            LocalSource {
                source,
                selected,
                endpoint,
                open,
                span,
            }
        })
        .collect();
    (!builder.cancellation.is_cancelled()).then_some(sources)
}

struct LocalTarget {
    /// The target's place in the full enumeration of candidate targets, so
    /// skipping irrelevant targets does not renumber the rest.
    id: usize,
    point: PointTarget,
    trace: super::consumers::TraceTarget,
    site: Option<GuardedPathSiteRef>,
    callee: Option<GuardedPathSiteRef>,
    ordinal: Option<u32>,
}

/// Targets are built only where a traced value can be consumed or an
/// uncertainty can stop a trace: `relevant` points, the lifetime points that
/// can affect a trace, and loop headers.
fn local_targets(
    builder: &super::traverse::RowBuilder<'_, '_>,
    index: &super::consumers::ConsumerIndex,
    relevant: &HashSet<crate::analyzer::semantic::ProgramPointId>,
    lifetime: &HashSet<crate::analyzer::semantic::ProgramPointId>,
    has_input: bool,
    write_occurrences: &HashSet<super::consumers::Occurrence>,
) -> Option<Vec<LocalTarget>> {
    use super::consumers::{Occurrence, TraceTarget};
    use crate::analyzer::semantic::SemanticEffect;
    let analysis = builder.analysis;
    let sem = analysis.sem;
    let mut targets = Vec::new();
    let mut id = 0usize;
    for point in sem.points() {
        if builder.cancellation.is_cancelled() {
            return None;
        }
        if !analysis.control.live(point.id) {
            continue;
        }
        let relevant_point = relevant.contains(&point.id);
        for (effect_index, event) in point.events.iter().enumerate() {
            let call = match event.effect {
                SemanticEffect::Invoke { call_site } => Some(call_site),
                _ => None,
            };
            let call_data = call.and_then(|call| sem.call_site(call));
            // Every selected write is the source of its own AfterSource target,
            // whatever effect the lowering used to define the local.
            let after_source = matches!(
                event.effect,
                SemanticEffect::Assignment { .. }
                    | SemanticEffect::MemoryStore { .. }
                    | SemanticEffect::MemoryLoad { .. }
                    | SemanticEffect::ValueFlow { .. }
            ) || write_occurrences.contains(&Occurrence {
                point: point.id,
                effect: effect_index,
            });
            if !relevant_point {
                id += 1
                    + usize::from(after_source)
                    + call_data.map_or(0, |call| {
                        usize::from(call.receiver.is_some()) + call.arguments.len()
                    });
                continue;
            }
            let occurrence = Occurrence {
                point: point.id,
                effect: effect_index,
            };
            let site = if !analysis::mapping_is_synthetic(sem, event.source) {
                Some(builder.site_ref(event.source, call))
            } else if matches!(
                event.effect,
                SemanticEffect::NormalExit | SemanticEffect::ExceptionalExit
            ) {
                // A procedure's end has no source of its own: the procedure is
                // the site a value unused at its end is last seen at.
                Some(GuardedPathSiteRef {
                    file: builder.path_string(),
                    range: Some(builder.range_of(&analysis.procedure.byte_span())),
                    call_site_id: None,
                    ast_id: None,
                    snippet: None,
                })
            } else {
                None
            };
            let make_point = || PointTarget {
                point: point.id,
                effect_index,
                source: event.source,
                operands: index.operands.get(&occurrence).cloned().unwrap_or_default(),
                operands_complete: !matches!(event.effect, SemanticEffect::Gap { .. }),
                call_site: call,
            };
            targets.push(LocalTarget {
                id,
                point: make_point(),
                trace: TraceTarget::Effect(occurrence),
                site: site.clone(),
                callee: None,
                ordinal: None,
            });
            id += 1;
            if after_source {
                let mut after = make_point();
                after.effect_index += 1;
                targets.push(LocalTarget {
                    id,
                    point: after,
                    trace: TraceTarget::AfterSource(occurrence),
                    site: site.clone(),
                    callee: None,
                    ordinal: None,
                });
                id += 1;
            }
            if let (Some(call_id), Some(call)) = (call, call_data) {
                let callee = Some(builder.site_ref(call.source, Some(call_id)));
                for (ordinal, value) in call.receiver.into_iter().map(|value| (None, value)).chain(
                    call.arguments
                        .iter()
                        .enumerate()
                        .map(|(i, arg)| (Some(i as u32), arg.value)),
                ) {
                    let site = sem
                        .value(value)
                        .filter(|value| !analysis::mapping_is_synthetic(sem, value.source))
                        .map(|value| builder.site_ref(value.source, None));
                    targets.push(LocalTarget {
                        id,
                        point: PointTarget {
                            point: point.id,
                            effect_index,
                            source: event.source,
                            operands: vec![value],
                            operands_complete: false,
                            call_site: Some(call_id),
                        },
                        trace: TraceTarget::Argument {
                            occurrence,
                            ordinal,
                        },
                        site,
                        callee: callee.clone(),
                        ordinal,
                    });
                    id += 1;
                }
            }
        }
    }
    for guard in sem.guard_facts() {
        if builder.cancellation.is_cancelled() {
            return None;
        }
        if !analysis.control.live(guard.point) {
            continue;
        }
        id += 1;
        if !relevant.contains(&guard.point) {
            continue;
        }
        let point = sem.point(guard.point).expect("guard point");
        targets.push(LocalTarget {
            id: id - 1,
            point: PointTarget {
                point: guard.point,
                effect_index: point.events.len(),
                source: guard.source,
                operands: index
                    .guard_operands
                    .get(&guard.id)
                    .cloned()
                    .unwrap_or_default(),
                operands_complete: !index.opaque_guards.contains(&guard.id),
                call_site: None,
            },
            trace: TraceTarget::Guard(guard.id),
            site: (!analysis::mapping_is_synthetic(sem, guard.source))
                .then(|| builder.site_ref(guard.source, None)),
            callee: None,
            ordinal: None,
        });
    }
    let mut seen_switches = HashSet::default();
    for switch in sem.switch_facts() {
        if builder.cancellation.is_cancelled() {
            return None;
        }
        if !seen_switches.insert(switch.point) {
            continue;
        }
        if !analysis.control.live(switch.point) {
            continue;
        }
        id += 1;
        if !relevant.contains(&switch.point) {
            continue;
        }
        let point = sem.point(switch.point).expect("switch point");
        targets.push(LocalTarget {
            id: id - 1,
            point: PointTarget {
                point: switch.point,
                effect_index: point.events.len(),
                source: switch.source,
                operands: index
                    .switch_operands
                    .get(&switch.point)
                    .cloned()
                    .unwrap_or_default(),
                operands_complete: !index.opaque_switches.contains(&switch.point),
                call_site: None,
            },
            trace: TraceTarget::Switch(switch.point),
            site: (!analysis::mapping_is_synthetic(sem, switch.source))
                .then(|| builder.site_ref(switch.source, None)),
            callee: None,
            ordinal: None,
        });
    }
    let entry = analysis.control.entry_point();
    let mut every_lifetime = index.lifetime_points.clone();
    every_lifetime.push(entry);
    every_lifetime.sort_by_key(|point| point.index());
    every_lifetime.dedup();
    for point_id in every_lifetime {
        if builder.cancellation.is_cancelled() {
            return None;
        }
        if !analysis.control.live(point_id) {
            continue;
        }
        id += 1;
        // The entry carries the reports for a source with no operand
        // location or no reaching definitions.
        if !lifetime.contains(&point_id) && !(has_input && point_id == entry) {
            continue;
        }
        let point = sem.point(point_id).expect("lifetime point");
        // The entry has no route of its own: a port reported open there is
        // witnessed by the one route to the entry's single live successor.
        // Without exactly one, no route witnesses it and the query says so.
        let witness = if point_id == entry {
            let mut next = analysis
                .control
                .successor_edges(point_id)
                .map(|(_, edge)| edge.target_point)
                .filter(|target| analysis.control.live(*target));
            next.next().filter(|_| next.next().is_none())
        } else {
            None
        };
        let at = witness.unwrap_or(point_id);
        let at_point = sem.point(at).expect("witness point");
        targets.push(LocalTarget {
            id: id - 1,
            point: PointTarget {
                point: at,
                effect_index: if witness.is_some() {
                    0
                } else {
                    at_point.events.len()
                },
                source: at_point.source,
                operands: Vec::new(),
                operands_complete: false,
                call_site: None,
            },
            trace: TraceTarget::Lifetime(point_id),
            site: (!analysis::mapping_is_synthetic(sem, point.source))
                .then(|| builder.site_ref(point.source, None)),
            callee: None,
            ordinal: None,
        });
    }
    for region in &analysis.regions.regions {
        if builder.cancellation.is_cancelled() {
            return None;
        }
        let headers: Vec<_> = if region.entries.is_empty() {
            region.members.iter().take(1).copied().collect()
        } else {
            region.entries.to_vec()
        };
        for point_id in headers {
            if !analysis.control.live(point_id) {
                continue;
            }
            let point = sem.point(point_id).expect("loop header");
            targets.push(LocalTarget {
                id,
                point: PointTarget {
                    point: point_id,
                    effect_index: point.events.len(),
                    source: point.source,
                    operands: Vec::new(),
                    operands_complete: false,
                    call_site: None,
                },
                trace: TraceTarget::Recurrence(point_id),
                site: (!analysis::mapping_is_synthetic(sem, point.source))
                    .then(|| builder.site_ref(point.source, None)),
                callee: None,
                ordinal: None,
            });
            id += 1;
        }
    }
    Some(targets)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn project_local_paths(
    builder: &mut super::traverse::RowBuilder<'_, '_>,
    semantic: &mut SemanticQueryContext<'_>,
    account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    port: ValueTransferPort,
    only: Option<&ContractPort>,
    result_of: Option<crate::analyzer::semantic::CallSiteId>,
    depth: u8,
    cap: usize,
    work_limit: usize,
    meter: &mut LocalMeter,
    rows: &mut Vec<Draft>,
    work_cut: &mut Option<String>,
    notes: &mut BTreeSet<String>,
) -> Truncation {
    #[cfg(test)]
    LOCAL_PROJECTIONS_FOR_TEST.with(|count| count.set(count.get() + 1));
    use super::consumers::{ConsumerIndex, Occurrence};
    let analysis = builder.analysis;
    let sem = analysis.sem;
    let event_count = sem
        .points()
        .iter()
        .map(|point| point.events.len())
        .fold(0usize, usize::saturating_add);
    let arguments = sem
        .call_sites()
        .iter()
        .map(|call| call.arguments.len())
        .fold(0usize, usize::saturating_add);
    let path_bytes = builder.path_string().len();
    let sites = event_count
        .saturating_mul(3)
        .saturating_add(arguments)
        .saturating_add(sem.guard_facts().len())
        .saturating_add(sem.switch_facts().len())
        .saturating_add(sem.points().len());
    let property_bytes = sem
        .memory_locations()
        .iter()
        .map(|location| match &location.kind {
            crate::analyzer::semantic::MemoryLocationKind::Property { key, .. } => key.len(),
            crate::analyzer::semantic::MemoryLocationKind::Field { .. }
            | crate::analyzer::semantic::MemoryLocationKind::Static { .. }
            | crate::analyzer::semantic::MemoryLocationKind::Index { .. }
            | crate::analyzer::semantic::MemoryLocationKind::Dereference { .. }
            | crate::analyzer::semantic::MemoryLocationKind::LexicalCell { .. }
            | crate::analyzer::semantic::MemoryLocationKind::Capture { .. } => 0,
        })
        .fold(0usize, usize::saturating_add);
    let field_bytes = sem
        .memory_locations()
        .iter()
        .filter(|location| {
            matches!(
                location.kind,
                crate::analyzer::semantic::MemoryLocationKind::Field { .. }
            )
        })
        .map(|location| analysis.span_of(location.source).len())
        .fold(0usize, usize::saturating_add)
        .saturating_add(
            sem.points()
                .iter()
                .flat_map(|point| point.events.iter())
                .filter(|event| {
                    matches!(
                        event.effect,
                        crate::analyzer::semantic::SemanticEffect::MemoryLoad { .. }
                            | crate::analyzer::semantic::SemanticEffect::MemoryStore { .. }
                    )
                })
                .map(|event| analysis.span_of(event.source).len())
                .fold(0usize, usize::saturating_add),
        );
    let switch_cases = sem
        .switch_facts()
        .iter()
        .map(|switch| switch.cases.len())
        .fold(0usize, usize::saturating_add);
    let scratch = sem
        .points()
        .len()
        .saturating_mul(512)
        .saturating_add(event_count.saturating_mul(1024))
        .saturating_add(arguments.saturating_mul(512))
        .saturating_add(sem.guard_facts().len().saturating_mul(1024))
        .saturating_add(sem.switch_facts().len().saturating_mul(1024))
        .saturating_add(switch_cases.saturating_mul(256))
        .saturating_add(sem.values().len().saturating_mul(
            128 + super::value_transfers::ROW_TRANSFER_CAP
                * std::mem::size_of::<super::consumers::TraceStep>(),
        ))
        .saturating_add(sem.memory_locations().len().saturating_mul(512))
        .saturating_add(property_bytes.saturating_mul(4))
        .saturating_add(field_bytes.saturating_mul(8))
        .saturating_add(sites.saturating_mul(path_bytes));
    if !account.admit_using(semantic, scratch) {
        return Truncation::BudgetRefused;
    }
    let cancel = builder.cancellation;
    let Some(index) = ConsumerIndex::build(analysis, cancel) else {
        account.release_using(semantic, scratch);
        return Truncation::Cancelled;
    };
    let Some(sources) = local_sources(builder, port, only, result_of, &index) else {
        account.release_using(semantic, scratch);
        return Truncation::Cancelled;
    };
    if sources.is_empty() {
        account.release_using(semantic, scratch);
        return Truncation::None;
    }
    // Include every possible propagation and kill of a selected binding, plus
    // global barriers. These blockers are fixed before the first memo exists.
    use crate::analyzer::semantic::SemanticEffect as Effect;
    let mut blockers: HashSet<_> = HashSet::default();
    blockers.extend(
        analysis
            .events
            .iter()
            .filter(|event| event.omitted_expansion)
            .map(|event| event.point),
    );
    let mut pending = Vec::new();
    let mut kills: HashMap<_, Vec<_>> = HashMap::default();
    let mut heap_source = false;
    let mut heap_bindings = HashSet::default();
    for source in &sources {
        match source.source {
            super::consumers::Source::Input { value } => pending.push(value),
            super::consumers::Source::LocalWrite {
                occurrence,
                binding,
                ..
            } => {
                blockers.insert(occurrence.point);
                pending.push(binding);
            }
            super::consumers::Source::MemoryWrite {
                occurrence,
                location,
                ..
            } => {
                blockers.insert(occurrence.point);
                heap_source = true;
                heap_bindings.extend(index.heap_binding(location));
            }
        }
    }
    for point in sem.points() {
        for event in &point.events {
            if heap_source
                && (super::consumers::heap_prior_escape_effect(&event.effect)
                    || matches!(event.effect, Effect::Assignment { .. }))
            {
                blockers.insert(point.id);
            }
            match event.effect {
                Effect::Assignment { target, .. } | Effect::ValueFlow { target, .. } => {
                    kills.entry(target).or_default().push(point.id);
                }
                Effect::MemoryLoad { result, .. } if heap_source => {
                    blockers.insert(point.id);
                    pending.push(result);
                }
                Effect::MemoryStore { .. }
                | Effect::Invoke { .. }
                | Effect::MemoryInterference
                | Effect::AggregateInitializer { .. }
                | Effect::Synchronization { .. }
                | Effect::CallableCreation { .. }
                | Effect::CallableReference { .. }
                | Effect::CaptureBind { .. }
                | Effect::Throw { .. }
                | Effect::AsyncSuspend { .. }
                    if heap_source =>
                {
                    blockers.insert(point.id);
                }
                _ => {}
            }
        }
    }
    let mut seen = HashSet::default();
    let guard_points: HashMap<_, _> = sem
        .guard_facts()
        .iter()
        .map(|guard| (guard.id, guard.point))
        .collect();
    while let Some(value) = pending.pop() {
        if cancel.is_cancelled() {
            account.release_using(semantic, scratch);
            return Truncation::Cancelled;
        }
        if !seen.insert(value) {
            continue;
        }
        blockers.extend(kills.get(&value).into_iter().flatten().copied());
        for occurrence in index.values.get(&value).into_iter().flatten() {
            blockers.insert(occurrence.point);
            match sem.point(occurrence.point).unwrap().events[occurrence.effect].effect {
                Effect::Assignment { target, .. } | Effect::ValueFlow { target, .. } => {
                    pending.push(target)
                }
                _ => {}
            }
        }
        for guard in index.guards.get(&value).into_iter().flatten() {
            if let Some(point) = guard_points.get(guard) {
                blockers.insert(*point);
            }
        }
        blockers.extend(index.switches.get(&value).into_iter().flatten().copied());
    }
    for guard in &index.opaque_guards {
        if let Some(point) = guard_points.get(guard) {
            blockers.insert(*point);
        }
    }
    blockers.extend(index.opaque_switches.iter().copied());
    // The procedure's ends are where a value nothing used is last seen.
    blockers.insert(analysis.control.normal_exit_point());
    blockers.insert(analysis.control.exceptional_exit_point());
    // A gap about values stops only traces of those values; any other gap
    // stops every trace.
    for point in sem.points() {
        for event in &point.events {
            if let Effect::Gap { gap } = event.effect
                && index.gap_relevant(gap, &seen, heap_source)
            {
                blockers.insert(point.id);
            }
        }
    }
    // A lifetime fact stops only the traces it can affect, so only those
    // facts' points constrain the fold and name targets.
    let (lifetime_targets, lifetime_blockers) =
        index.relevant_lifetime(&seen, &heap_bindings, heap_source);
    blockers.extend(lifetime_blockers);
    let lifetime_targets: HashSet<_> = lifetime_targets.into_iter().collect();
    let has_input = sources
        .iter()
        .any(|source| matches!(source.source, super::consumers::Source::Input { .. }));
    let write_occurrences: HashSet<_> = sources
        .iter()
        .filter_map(|source| match source.source {
            super::consumers::Source::Input { .. } => None,
            super::consumers::Source::LocalWrite { occurrence, .. }
            | super::consumers::Source::MemoryWrite { occurrence, .. } => Some(occurrence),
        })
        .collect();
    let Some(targets) = local_targets(
        builder,
        &index,
        &blockers,
        &lifetime_targets,
        has_input,
        &write_occurrences,
    ) else {
        account.release_using(semantic, scratch);
        return Truncation::Cancelled;
    };
    if targets.is_empty() {
        account.release_using(semantic, scratch);
        return Truncation::None;
    }
    let mut sites = HashMap::default();
    let mut field_paths = HashMap::default();
    for point in sem.points() {
        if cancel.is_cancelled() {
            account.release_using(semantic, scratch);
            return Truncation::Cancelled;
        }
        for (effect, event) in point.events.iter().enumerate() {
            let site = (!analysis::mapping_is_synthetic(sem, event.source))
                .then(|| builder.site_ref(event.source, None));
            let occurrence = Occurrence {
                point: point.id,
                effect,
            };
            if let crate::analyzer::semantic::SemanticEffect::MemoryLoad { location, .. } =
                event.effect
                && let Some(path) = index.field_path(location)
            {
                field_paths.insert(occurrence, path);
            }
            sites.insert(occurrence, site);
        }
    }
    builder.set_fold_blockers(blockers);
    builder.walk_state_limit = Some(work_limit);
    let procedure = builder.procedure_ref();
    // A port that cannot be traced (an open disposition of the inventory, or no
    // operand location) is reported as exactly one open row at its own route,
    // without a trace.
    let port_open: Vec<Option<&'static str>> = sources
        .iter()
        .map(|source| {
            source.open.or_else(|| {
                (source.selected.site.is_none() || source.selected.written_operand == "<unknown>")
                    .then_some("source_location_missing")
            })
        })
        .collect();
    let missing_sources: Vec<usize> = (0..sources.len())
        .filter(|i| port_open[*i].is_some())
        .collect();
    #[cfg(test)]
    INVENTORY_FOR_TEST.with(|inventory| {
        inventory.borrow_mut().extend(sources.iter().map(|source| {
            (
                source.selected.kind,
                source.selected.site.as_ref().and_then(|site| site.range),
            )
        }))
    });
    let mut reported = vec![false; sources.len()];
    let set = super::consumers::SourceSet::new(
        sources
            .iter()
            .zip(&port_open)
            .map(|(source, open)| open.is_none().then_some(source.source))
            .collect(),
        &index,
    );
    let entry = analysis.control.entry_point();
    // Each inventory port has the target its row or trace starts from.
    let after_sources: HashSet<_> = targets
        .iter()
        .filter_map(|target| match target.trace {
            super::consumers::TraceTarget::AfterSource(occurrence) => Some(occurrence),
            _ => None,
        })
        .collect();
    for occurrence in &write_occurrences {
        assert!(
            after_sources.contains(occurrence),
            "write port {occurrence:?} has no target"
        );
    }
    assert!(
        !has_input
            || targets.iter().any(|target| matches!(
                target.trace,
                super::consumers::TraceTarget::Lifetime(point) if point == entry
            )),
        "the input ports have no entry target"
    );
    let mut states = meter.states;
    let mut families = 0usize;
    let mut replay_steps = meter.replay_steps;
    let mut family_work_cut = false;
    let mut stop = Truncation::None;
    let mut row_cap = false;
    let reach_table_cost = sem.points().len();
    let mut reach_cache = None;
    for target in &targets {
        states = states.saturating_add(1);
        if states >= work_limit {
            *work_cut = Some(format!("{port:?} at {:?}", target.site));
            break;
        }
        if builder.cancellation.is_cancelled() {
            stop = Truncation::Cancelled;
            break;
        }
        #[cfg(test)]
        if CANCEL_REVERSE_FOR_TEST.with(|flag| flag.replace(false)) {
            cancel.cancel();
        }
        // Targets at one point share one reverse reachability. Computing it
        // costs a membership table over every point plus its traversal, charged
        // to the same allowance as the witness walk.
        if reach_cache
            .as_ref()
            .is_none_or(|(point, _)| *point != target.point.point)
        {
            states = states.saturating_add(reach_table_cost);
            if states >= work_limit {
                *work_cut = Some(format!("{port:?} at {:?}", target.site));
                break;
            }
            let Some(reaches) = builder.reverse_reach(target.point.point) else {
                stop = if cancel.is_cancelled() {
                    Truncation::Cancelled
                } else {
                    Truncation::BudgetRefused
                };
                break;
            };
            #[cfg(test)]
            REACH_TABLES_FOR_TEST.with(|count| count.set(count.get() + 1));
            let work = reaches.work();
            states = states
                .saturating_add(work.node_visits)
                .saturating_add(work.edge_visits);
            reach_cache = Some((target.point.point, reaches));
            if states >= work_limit {
                *work_cut = Some(format!("{port:?} at {:?}", target.site));
                break;
            }
        }
        let reaches = &reach_cache.as_ref().expect("reachability computed").1;
        let unreported: Vec<usize> = missing_sources
            .iter()
            .copied()
            .filter(|i| match sources[*i].source {
                super::consumers::Source::Input { .. } => matches!(
                    target.trace,
                    super::consumers::TraceTarget::Lifetime(point) if point == entry
                ),
                super::consumers::Source::LocalWrite { occurrence, .. }
                | super::consumers::Source::MemoryWrite { occurrence, .. } => matches!(
                    target.trace,
                    super::consumers::TraceTarget::AfterSource(point) if point == occurrence
                ),
            })
            .collect();
        // No selected write can reach this target, so no family can hold one.
        states = states.saturating_add(set.write_points());
        if states >= work_limit {
            *work_cut = Some(format!("{port:?} at {:?}", target.site));
            break;
        }
        if unreported.is_empty()
            && !set.can_reach(|point| reaches.contains(&analysis.control, point))
        {
            continue;
        }
        #[cfg(test)]
        LOCAL_WALKS_FOR_TEST.with(|count| count.set(count.get() + 1));
        let result = builder.visit_witness_paths(
            WitnessTarget::Point(&target.point),
            reaches,
            &mut states,
            semantic,
            account,
            &mut |path, parts, semantic, account| {
                families = families.saturating_add(1);
                if families >= work_limit {
                    family_work_cut = true;
                    return Err(Truncation::BudgetRefused);
                }
                if parts.anchor || parts.route_count == 0 {
                    return Ok(());
                }
                replay_steps = replay_steps.saturating_add(path.points.len());
                if replay_steps > work_limit {
                    #[cfg(test)]
                    REPLAY_CUT_FOR_TEST.with(|flag| flag.set(true));
                    family_work_cut = true;
                    return Err(Truncation::BudgetRefused);
                }
                let traced = set.on_path(path.points);
                // An untraceable port is one open row, not one per route.
                if !traced && unreported.iter().all(|i| reported[*i]) {
                    return Ok(());
                }
                let mut stops: Vec<(usize, super::consumers::TraceStop)> = unreported
                    .iter()
                    .filter(|i| !reported[**i])
                    .map(|i| {
                        (
                            *i,
                            super::consumers::TraceStop::Open {
                                steps: Vec::new(),
                                reason: port_open[*i].expect("an unreported port is open"),
                            },
                        )
                    })
                    .collect();
                if traced {
                    // One pass for every source, charged once for the path.
                    let replay_cost = path
                        .points
                        .iter()
                        .map(|point| {
                            1usize
                                .saturating_add(sem.point(*point).map_or(0, |row| row.events.len()))
                        })
                        .fold(0usize, usize::saturating_add);
                    replay_steps = replay_steps.saturating_add(replay_cost);
                    if replay_steps > work_limit {
                        #[cfg(test)]
                        REPLAY_CUT_FOR_TEST.with(|flag| flag.set(true));
                        family_work_cut = true;
                        return Err(Truncation::BudgetRefused);
                    }
                    if !semantic.charge_consumer_traversal(
                        analysis.procedure.file(),
                        replay_cost,
                        "value-transfers downstream",
                    ) {
                        return Err(if cancel.is_cancelled() {
                            Truncation::Cancelled
                        } else {
                            Truncation::BudgetRefused
                        });
                    }
                    let mut work = 0usize;
                    match super::consumers::trace_family(
                        analysis,
                        &index,
                        &set,
                        path.points,
                        target.trace,
                        trace_transfer_cap(),
                        cancel,
                        &mut work,
                        work_limit - replay_steps,
                    ) {
                        super::consumers::FamilyTrace::Cancelled => {
                            return Err(Truncation::Cancelled);
                        }
                        super::consumers::FamilyTrace::Cut => {
                            #[cfg(test)]
                            REPLAY_CUT_FOR_TEST.with(|flag| flag.set(true));
                            family_work_cut = true;
                            return Err(Truncation::BudgetRefused);
                        }
                        super::consumers::FamilyTrace::Done(done) => {
                            replay_steps = replay_steps.saturating_add(work);
                            stops.extend(done);
                        }
                    }
                    stops.sort_by_key(|(i, _)| *i);
                }
                for (source_index, trace) in stops {
                    // A write that is open at its own occurrence (a pattern
                    // binder, an escaped or unrepresentable heap place) is
                    // open on every route alike: one row.
                    let own = match sources[source_index].source {
                        super::consumers::Source::Input { .. } => None,
                        super::consumers::Source::LocalWrite { occurrence, .. }
                        | super::consumers::Source::MemoryWrite { occurrence, .. } => {
                            Some(occurrence)
                        }
                    };
                    if reported[source_index]
                        && matches!(trace, super::consumers::TraceStop::Open { .. })
                        && matches!(
                            (target.trace, own),
                            (super::consumers::TraceTarget::AfterSource(at), Some(own)) if at == own
                        )
                    {
                        continue;
                    }
                    reported[source_index] = true;
                    let source = &sources[source_index];
                    let mut row = local_row(
                        &procedure,
                        source,
                        target,
                        parts,
                        trace,
                        &sites,
                        &field_paths,
                        port,
                        depth,
                    );
                    let mut digest =
                        LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.v1");
                    digest.push(
                        procedure
                            .procedure_id
                            .as_deref()
                            .unwrap_or_default()
                            .as_bytes(),
                    );
                    digest.push(&(target.id as u64).to_le_bytes());
                    let key: Vec<u8> = parts
                        .identity_key()
                        .iter()
                        .flat_map(|value| value.to_le_bytes())
                        .collect();
                    digest.push(&key);
                    push_row_identity(&row, &mut digest);
                    row.transfer_id = digest.finish().to_string();
                    let charged = row_bytes(&row);
                    if !account.admit_using(semantic, charged) {
                        return Err(Truncation::BudgetRefused);
                    }
                    let mut key = vec![source_index as u32, target.id as u32];
                    key.extend_from_slice(parts.identity_key());
                    let location = source
                        .span
                        .clone()
                        .map(|span| (analysis.procedure.file().clone(), span));
                    let guard_frames = vec![0; row.guards.len()];
                    let open_frames_len = row.open.len();
                    let step_frames_len = row.transfers.len();
                    let loop_frames_len = row.loops.len();
                    // An argument sink above the depth bound is entered later,
                    // while the walk that owns the callees can resolve its call.
                    let enter = (row.sink.kind == ValueTransferEndpointKind::Argument && depth > 0)
                        .then(|| {
                            Some(Enter {
                                call: target.point.call_site?,
                                ordinal: target.ordinal,
                                site: target.callee.clone()?,
                            })
                        })
                        .flatten();
                    rows.push(Draft {
                        key,
                        row,
                        location,
                        enter,
                        guard_frames,
                        step_frames: vec![0; step_frames_len],
                        loop_frames: vec![0; loop_frames_len],
                        open_frames: vec![0; open_frames_len],
                        charged,
                        reserved: false,
                        returns: false,
                        frame_crossings: Vec::new(),
                        frame_callers: Vec::new(),
                    });
                    if rows.len() >= cap {
                        row_cap = true;
                        return Err(Truncation::BudgetRefused);
                    }
                }
                Ok(())
            },
        );
        if result != Truncation::None {
            if builder.walk_limit_reached || family_work_cut {
                *work_cut = Some(format!("{port:?} at {:?}", target.site));
            } else if !row_cap {
                stop = result;
            }
            break;
        }
    }
    // A port has a row, or a note saying no route witnesses it; it never
    // vanishes.
    if stop == Truncation::None && work_cut.is_none() && !row_cap && !family_work_cut {
        for (i, reported) in reported.iter().enumerate() {
            if !reported {
                notes.insert(format!(
                    "no represented route reaches the port {}",
                    sources[i].selected.written_operand
                ));
            }
        }
    }
    meter.states = states;
    meter.replay_steps = replay_steps;
    account.release_using(semantic, scratch);
    stop
}

fn collect_ports(
    builder: &mut super::traverse::RowBuilder<'_, '_>,
    semantic: &mut SemanticQueryContext<'_>,
    account: &super::super::semantic::GuardedPathsResidentAccount<'_, '_>,
    ports: &mut PortOperands,
    port: ValueTransferPort,
    cap: usize,
) -> Truncation {
    use crate::analyzer::semantic::SemanticEffect;
    let analysis = builder.analysis;
    let mut retained = 0usize;
    for event in &analysis.events {
        if retained >= cap {
            break;
        }
        if builder.cancellation.is_cancelled() {
            return Truncation::Cancelled;
        }
        #[cfg(test)]
        if event.kind == GuardedPathEventKind::Raise
            && let Some(SemanticEffect::Invoke { call_site }) = analysis
                .sem
                .point(event.point)
                .and_then(|point| point.events.get(event.index))
                .map(|event| &event.effect)
            && let Some(call) = analysis.sem.call_site(*call_site)
            && !call.arguments.is_empty()
        {
            RAISE_ARGUMENTS_FOR_TEST.with(|count| count.set(count.get() + call.arguments.len()));
        }
        if !matches!(
            (port, event.kind),
            (ValueTransferPort::Return, GuardedPathEventKind::Return)
                | (ValueTransferPort::Argument, GuardedPathEventKind::Call)
        ) {
            continue;
        }
        let Some(effect) = analysis
            .sem
            .point(event.point)
            .and_then(|point| point.events.get(event.index))
        else {
            continue;
        };
        let mut operands = Vec::new();
        let mut add = |kind, value, callee, ordinal, call| {
            let mapped = analysis
                .sem
                .value(value)
                .filter(|value| !analysis::mapping_is_synthetic(analysis.sem, value.source));
            let site = mapped.map(|value| builder.site_ref(value.source, None));
            let span = mapped.map(|value| analysis.span_of(value.source));
            let written = site.as_ref().and_then(|site| site.snippet.clone());
            operands.push(PortOperand {
                kind,
                written,
                site,
                span,
                callee,
                ordinal,
                call,
            });
        };
        match &effect.effect {
            SemanticEffect::ProcedureReturn { value: Some(value) }
                if port == ValueTransferPort::Return =>
            {
                add(
                    ValueTransferSelectedPortKind::Return,
                    *value,
                    None,
                    None,
                    None,
                )
            }
            SemanticEffect::Invoke { call_site } if port == ValueTransferPort::Argument => {
                if let Some(call) = analysis.sem.call_site(*call_site) {
                    let site = Some(builder.site_ref(call.source, Some(*call_site)));
                    let remaining = cap - retained;
                    if let Some(receiver) = call.receiver {
                        add(
                            ValueTransferSelectedPortKind::Receiver,
                            receiver,
                            site.clone(),
                            None,
                            Some(*call_site),
                        );
                    }
                    for (ordinal, argument) in call
                        .arguments
                        .iter()
                        .enumerate()
                        .take(remaining.saturating_sub(usize::from(call.receiver.is_some())))
                    {
                        add(
                            ValueTransferSelectedPortKind::Argument,
                            argument.value,
                            site.clone(),
                            Some(ordinal as u32),
                            Some(*call_site),
                        );
                    }
                }
            }
            _ => {}
        }
        if !operands.is_empty() {
            retained = retained.saturating_add(operands.len());
            operands.shrink_to_fit();
            let bytes = operands.capacity() * std::mem::size_of::<PortOperand>()
                + 64
                + operands
                    .iter()
                    .map(|operand| {
                        operand.written.as_ref().map_or(0, String::capacity)
                            + super::state_effects::site_heap(&operand.site)
                            + super::state_effects::site_heap(&operand.callee)
                    })
                    .sum::<usize>();
            if !account.admit_using(semantic, bytes) {
                return Truncation::BudgetRefused;
            }
            ports.insert((event.point.index() as u32, event.index as u32), operands);
        }
    }
    Truncation::None
}

#[allow(clippy::too_many_arguments)]
pub(super) fn with_port_summary(
    analyzer: &dyn IAnalyzer,
    token: QueryToken<'_>,
    semantic: Option<&mut SemanticQueryContext<'_>>,
    cancellation: Option<&CancellationToken>,
    diagnostics: &mut Vec<CodeQueryDiagnostic>,
    sink: &mut DiagnosticSink,
    language: &'static str,
    procedure: &SemanticProcedureValue,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    depth: u8,
    port: ValueTransferPort,
) -> Vec<PipelineValue> {
    let uncancelled = CancellationToken::new();
    let cancel = cancellation.unwrap_or(&uncancelled);
    if cancel.is_cancelled() {
        super::super::pipeline::push_cancelled_diagnostic(diagnostics);
        return Vec::new();
    }
    let Some(semantic) = semantic else {
        push_once(
            diagnostics,
            sink,
            partial_diagnostic(
                language,
                brokk_bifrost_core::bounded_prose!(
                    "value-transfers requires a semantic workspace and none is available"
                ),
            ),
        );
        return Vec::new();
    };
    let path = rel_path_string(procedure.file());
    let mut report = Report::new(language, diagnostics, sink);
    let provider = semantic.icfg_provider();
    let plan = interproc::plan_outgoing(
        semantic,
        &provider,
        &mut report,
        cancel,
        procedure,
        None,
        0,
        &path,
    );
    let caller_sites = HashMap::default();
    let wanted = |kind| match port {
        ValueTransferPort::Return => kind == GuardedPathEventKind::Return,
        ValueTransferPort::Argument => kind == GuardedPathEventKind::Call,
        ValueTransferPort::Input | ValueTransferPort::Write => false,
    };
    let needs = summary::Needs {
        wanted: &wanted,
        direction: GuardedPathDirection::Outgoing,
        depth: 0,
        pinned: None,
        caller_sites: &caller_sites,
        exit_payloads: matches!(port, ValueTransferPort::Return | ValueTransferPort::Write),
        callee_substitution: false,
        port: Some(port),
    };
    let account = super::super::semantic::GuardedPathsResidentAccount::new(semantic);
    let mut ports = PortOperands::default();
    let cap = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows)
        .saturating_add(1);
    let mut local_rows = Vec::new();
    let mut work_cut = None;
    let mut notes = BTreeSet::new();
    let mut meter = LocalMeter {
        states: 0,
        replay_steps: 0,
    };
    let Some(summarized) = summary::summarize_live(
        analyzer,
        token,
        &account,
        &provider,
        cancel,
        &mut report,
        &plan.arena,
        procedure,
        &needs,
        &mut |builder, semantic, account| match port {
            ValueTransferPort::Return | ValueTransferPort::Argument => {
                collect_ports(builder, semantic, account, &mut ports, port, cap)
            }
            ValueTransferPort::Input | ValueTransferPort::Write => project_local_paths(
                builder,
                semantic,
                account,
                port,
                None,
                None,
                depth,
                cap,
                work_limit(cap),
                &mut meter,
                &mut local_rows,
                &mut work_cut,
                &mut notes,
            ),
        },
    ) else {
        return Vec::new();
    };
    let engine = Engine::new(
        &account,
        summarized.summaries,
        summarized.states,
        summarized.truncation,
    );
    let Some(summary) = engine.try_summary(0) else {
        return Vec::new();
    };
    let mut classification: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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
    let mut run = ExitRun {
        report: &mut report,
        engine: &engine,
        summary,
        path,
        classification,
    };
    let ambient = Ambient {
        analyzer,
        token,
        cancel,
        language,
    };
    if matches!(port, ValueTransferPort::Input | ValueTransferPort::Write) {
        if depth > 0 {
            local_rows = enter_callees(
                &ambient,
                &account,
                run.report,
                procedure,
                depth,
                cap,
                meter,
                work_cut.is_some(),
                local_rows,
                &mut run.classification,
                &engine,
                None,
            );
        }
        if let Some(cut) = work_cut {
            let stop = downstream_work_stop();
            let mut kept_rows = Vec::with_capacity(local_rows.len());
            for mut draft in local_rows {
                // The walk reserved `CUT_FRONTIER_RESERVE` on every row it
                // admitted or kept before this cut: attaching the frontier
                // consumes that reserve, never a second charge.
                if depth > 0 {
                    draft.row.proof = ValueTransferProof::OpenPrefix;
                    kept_rows.push(finish_reserved_stop(draft, std::slice::from_ref(&stop)));
                    continue;
                }
                let extra = 512
                    + draft
                        .row
                        .sink
                        .site
                        .as_ref()
                        .map_or(0, |site| site.file.len());
                if !engine.charge(extra) {
                    break;
                }
                draft.row.proof = ValueTransferProof::OpenPrefix;
                kept_rows.push(finish_open(draft, std::slice::from_ref(&stop)));
            }
            local_rows = kept_rows;
            run.report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!(
                    "value-transfers exceeded the downstream witness work limit for {cut}"
                ),
                exhausted_root(
                    run.path.clone(),
                    procedure.wire_id(),
                    "guarded_paths/witness_work",
                    0,
                    cap.saturating_mul(1024).saturating_add(4096).min(50_000),
                ),
            );
        }
        return finish_local_rows(run, language, procedure, budget, limits, local_rows);
    }
    project_return(
        run, &ambient, &account, language, procedure, budget, limits, depth, &ports, port,
    )
}

#[derive(Clone)]
pub(super) struct Draft {
    pub(super) key: Vec<u32>,
    pub(super) row: CodeQueryValueTransfer,
    pub(super) location: Option<(ProjectFile, std::ops::Range<usize>)>,
    /// The call a row ending at an argument above the depth bound still has to
    /// enter, retained while the caller's local IR is live.
    pub(super) enter: Option<Enter>,
    /// The call frame of each guard, parallel to `row.guards`: the seed's own
    /// is 0 and each entered invocation has its own. Guards are compared and
    /// merged only within one frame. Wire guards carry no frame.
    pub(super) guard_frames: Vec<u32>,
    /// The call frame of each transfer, parallel to `row.transfers`: the step
    /// into a formal belongs to the frame it enters.
    pub(super) step_frames: Vec<u32>,
    /// The call frame of each loop summary, parallel to `row.loops`.
    pub(super) loop_frames: Vec<u32>,
    /// The call frame of each frontier, parallel to `row.open`, with the same
    /// numbering as `guard_frames`: a cap drops the frontiers of a frame whose
    /// step into the formal it did not keep.
    pub(super) open_frames: Vec<u32>,
    /// The resident bytes the walk's account holds for this row, which a row
    /// that is replaced gives back.
    pub(super) charged: usize,
    /// `charged` includes the interprocedural walk's cut-frontier reserve: the
    /// row may still gain the stop frontiers the walk attaches after a budget
    /// stop, and that budget already paid for them. A row the walk did not
    /// admit keeps its own charge only.
    pub(super) reserved: bool,
    /// The row ends at its procedure's return and still has to continue in the
    /// callers, while the walk can find them.
    pub(super) returns: bool,
    /// The execution crossing (an `ActualFormal` or `ReturnResult` step,
    /// counted from 1 in transfer order) each `call_frames` entry names,
    /// parallel to `row.call_frames`: a transfer cap keeps the frames whose
    /// crossing it kept.
    pub(super) frame_crossings: Vec<u32>,
    /// Whether each `call_frames` entry is a caller frame (a returned value
    /// crossing up into a caller), parallel to `row.call_frames`: caller
    /// frames list outermost first, before the outgoing frames.
    pub(super) frame_callers: Vec<bool>,
}

/// The call and actual an argument sink names.
#[derive(Clone)]
pub(super) struct Enter {
    pub(super) call: crate::analyzer::semantic::CallSiteId,
    /// `None` is the receiver.
    pub(super) ordinal: Option<u32>,
    pub(super) site: GuardedPathSiteRef,
}

impl BudgetTailRow for Draft {
    fn opens(&self) -> impl Iterator<Item = &GuardedPathOpenFrontier> {
        let budget_index = self
            .row
            .transfers_truncated
            .then_some(self.row.sink.open_index)
            .flatten();
        self.row
            .open
            .iter()
            .enumerate()
            .filter(move |(index, _)| Some(*index as u32) != budget_index)
            .map(|(_, open)| open)
    }
    fn complete(&self) -> bool {
        self.row.complete
    }
}

fn finish_local_rows(
    run: ExitRun<'_, '_, '_, '_, '_>,
    language: &'static str,
    procedure: &SemanticProcedureValue,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    mut rows: Vec<Draft>,
) -> Vec<PipelineValue> {
    let ExitRun {
        report,
        engine,
        summary,
        path,
        classification,
    } = run;
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    // The procedure-level incompleteness set is one frontier of every row.
    let mut retained = 0;
    for draft in &mut rows {
        let before = row_bytes(&draft.row);
        super::value_transfers::finalize_row(&mut draft.row, &summary.procedure_open, &path);
        if !engine.charge(row_bytes(&draft.row).saturating_sub(before)) {
            report.budget(
                CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                budget_prose!("value-transfers could not retain a composed row"),
                exhausted_root(
                    path.clone(),
                    procedure.wire_id(),
                    "guarded_paths/retained_bytes",
                    0,
                    0,
                ),
            );
            break;
        }
        retained += 1;
    }
    rows.truncate(retained);
    emit_rows(
        report,
        engine.truncation,
        classification,
        path,
        language,
        procedure,
        budget,
        limits,
        rows,
    )
}

/// The one output path of every downstream port: the content diagnostics of the
/// rows' opens, the pipeline row limit, the advisory and the operational
/// transfer-cap stop, then the rows as pipeline values.
#[allow(clippy::too_many_arguments)]
fn emit_rows(
    report: &mut Report<'_>,
    truncation: Truncation,
    classification: BTreeMap<String, BTreeSet<String>>,
    path: String,
    language: &'static str,
    procedure: &SemanticProcedureValue,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    mut rows: Vec<Draft>,
) -> Vec<PipelineValue> {
    finish_budget_tail(
        &mut rows,
        classification,
        truncation,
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
        push_once(
            report.diagnostics,
            report.sink,
            bounded_diagnostic(
                "workspace",
                brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                    "value-transfers does not SMT-decide guard conjunctions; rows with feasibility: represented_cfg_path certify represented control-flow paths only",
                ),
                CodeQueryDiagnosticImpact::Advisory,
            ),
        );
    }
    if rows.iter().any(|draft| draft.row.transfers_truncated) {
        report.budget(
            CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
            budget_prose!("value-transfers cut a transfer chain at its cap"),
            exhausted_root(
                path,
                procedure.wire_id(),
                "guarded_paths/transfer_cap",
                super::payload::TRANSFER_CAP,
                super::payload::TRANSFER_CAP,
            ),
        );
    }
    rows.into_iter()
        .map(|Draft { row, location, .. }| {
            PipelineValue::ValueTransfer(Box::new(super::super::located_row::ValueTransferValue {
                row,
                procedure_file: procedure.file().clone(),
                event_location: location.map(|(file, span)| (file, Some(span))),
            }))
        })
        .collect()
}

/// Add the endpoint frontier, then resolve its index only after the final sort.
fn finish_open_index(
    open: &mut Vec<GuardedPathOpenFrontier>,
    stopped: Option<(GuardedPathOpenKind, String)>,
    at: FrontierAt,
) -> Option<u32> {
    if let Some((kind, detail)) = &stopped {
        push_open_at(open, *kind, detail.clone(), at);
    }
    open.sort_by(|a, b| (a.kind as u8, &a.detail).cmp(&(b.kind as u8, &b.detail)));
    stopped.map(|(kind, detail)| {
        open.iter()
            .position(|item| item.kind == kind && item.detail == detail)
            .expect("pushed frontier") as u32
    })
}

#[allow(clippy::too_many_arguments)]
fn local_row(
    procedure: &GuardedPathProcedureRef,
    source: &LocalSource,
    target: &LocalTarget,
    parts: &PathParts,
    trace: super::consumers::TraceStop,
    sites: &HashMap<super::consumers::Occurrence, Option<GuardedPathSiteRef>>,
    field_paths: &HashMap<super::consumers::Occurrence, Vec<String>>,
    port: ValueTransferPort,
    depth: u8,
) -> CodeQueryValueTransfer {
    use super::consumers::TraceStop;
    let (steps, mut kind, mut stopped, cut) = match trace {
        TraceStop::Reached { steps, kind } => (steps, kind, None, false),
        TraceStop::Open { steps, reason } => (
            steps,
            ValueTransferEndpointKind::Open,
            Some((
                match reason {
                    "pattern_binding" => GuardedPathOpenKind::WriteOriginUnclassified,
                    "cfg_dependent_formal" | "pattern_parameter" => {
                        GuardedPathOpenKind::ExitOperandOpen
                    }
                    "async_body_flow_open" => GuardedPathOpenKind::AsyncBodyFlowOpen,
                    _ => GuardedPathOpenKind::TraceOpen,
                },
                reason.to_owned(),
            )),
            false,
        ),
        TraceStop::Recurrence { steps } => (
            steps,
            ValueTransferEndpointKind::Recurrence,
            Some((
                GuardedPathOpenKind::LoopCrossIterationHistoryOpen,
                "loop_recurrence: a separately proven cycle revisits this binding".to_owned(),
            )),
            false,
        ),
        TraceStop::Budget { steps } => (
            steps,
            ValueTransferEndpointKind::Open,
            Some((
                GuardedPathOpenKind::BudgetExceeded,
                "transfer_cap: the sink end of this trace was cut".to_owned(),
            )),
            true,
        ),
    };
    if !cut && (source.selected.site.is_none() || source.selected.written_operand == "<unknown>") {
        kind = ValueTransferEndpointKind::Open;
        stopped = Some((
            GuardedPathOpenKind::MissingEventLocation,
            "selected source has no operand location".to_owned(),
        ));
    } else if !cut && target.site.is_none() {
        kind = ValueTransferEndpointKind::Open;
        stopped = Some((
            GuardedPathOpenKind::MissingEventLocation,
            "consumer has no source location".to_owned(),
        ));
    } else if kind == ValueTransferEndpointKind::Argument
        && depth > 0
        && (target.point.call_site.is_none() || target.callee.is_none())
    {
        // Entering needs the call and its reported site; without them the
        // argument stays an open frontier, as it was above the first frame.
        kind = ValueTransferEndpointKind::Open;
        stopped = Some(super::value_transfers_downstream_interproc::unentered_argument(depth));
    }
    let mut transfers = Vec::with_capacity(steps.len());
    for step in steps {
        let site = sites.get(&step.occurrence).cloned().flatten();
        if site.is_none() && stopped.is_none() {
            kind = ValueTransferEndpointKind::Open;
            stopped = Some((
                GuardedPathOpenKind::MissingEventLocation,
                "a transfer has no source location".to_owned(),
            ));
        }
        transfers.push(ValueTransferStep {
            tag: step.tag,
            site,
            path: field_paths
                .get(&step.occurrence)
                .cloned()
                .unwrap_or_default(),
        });
    }
    transfers.shrink_to_fit();
    let mut open = parts.open.clone();
    super::expand::finish_omitted_opens(
        &mut open,
        parts.omitted.clone(),
        parts.omitted_open.clone(),
    );
    let open_index = finish_open_index(
        &mut open,
        stopped,
        target
            .site
            .as_ref()
            .map_or_else(FrontierAt::nowhere, FrontierAt::site),
    );
    open.shrink_to_fit();
    let mut alternatives = Vec::new();
    super::expand::push_alternatives(&mut alternatives, 0, parts);
    alternatives.shrink_to_fit();
    let sink = ValueTransferEndpoint {
        kind,
        site: target.site.clone(),
        written_operand: target.site.as_ref().and_then(|site| site.snippet.clone()),
        place: None,
        callee: target.callee.clone(),
        ordinal: target.ordinal,
        depth_boundary: kind == ValueTransferEndpointKind::Argument && depth == 0,
        open_index,
    };
    let complete = open.is_empty();
    CodeQueryValueTransfer {
        transfer_id: String::new(),
        procedure: procedure.clone(),
        direction: ValueTransferDirection::Downstream,
        port,
        depth_requested: depth,
        selected_port: source.selected.clone(),
        source: source.endpoint.clone(),
        sink,
        transfers,
        transfers_truncated: cut,
        guards: parts.guards.clone(),
        collapsed_branches: parts.collapsed_branches.clone(),
        alternatives,
        route_count: parts.route_count,
        loops: parts.loops.clone(),
        feasibility: parts.feasibility,
        proof: if !complete {
            ValueTransferProof::OpenPrefix
        } else {
            ValueTransferProof::Closed
        },
        open,
        complete,
        call_frames: Vec::new(),
    }
}

fn port_row(
    procedure: &GuardedPathProcedureRef,
    record: &GuardedPathEvent,
    parts: &PathParts,
    operand: &PortOperand,
    depth: u8,
    port: ValueTransferPort,
) -> CodeQueryValueTransfer {
    let written = operand
        .written
        .clone()
        .unwrap_or_else(|| "<unknown>".to_owned());
    let site = record.file.as_ref().map(|file| GuardedPathSiteRef {
        file: file.clone(),
        range: record.range,
        call_site_id: None,
        ast_id: None,
        snippet: None,
    });
    let port_site = if port == ValueTransferPort::Argument {
        operand.site.clone()
    } else {
        site.clone()
    };
    let mut open = parts.open.clone();
    super::expand::finish_omitted_opens(
        &mut open,
        parts.omitted.clone(),
        parts.omitted_open.clone(),
    );
    let stopped = if operand.written.is_none() || operand.site.is_none() {
        Some((
            if port == ValueTransferPort::Return {
                GuardedPathOpenKind::ExitOperandOpen
            } else {
                GuardedPathOpenKind::TraceOpen
            },
            "port operand has no source location".to_owned(),
        ))
    } else if depth > 0
        && port == ValueTransferPort::Argument
        && (operand.call.is_none() || operand.callee.is_none())
    {
        // Entering needs the call and its reported site.
        Some(super::value_transfers_downstream_interproc::unentered_argument(depth))
    } else if site.is_none() {
        Some((
            GuardedPathOpenKind::MissingEventLocation,
            "return port has no source location".to_owned(),
        ))
    } else {
        None
    };
    let open_index = finish_open_index(&mut open, stopped, FrontierAt::event(record));
    open.shrink_to_fit();
    let mut alternatives = Vec::new();
    super::expand::push_alternatives(&mut alternatives, 0, parts);
    alternatives.shrink_to_fit();
    let endpoint = |kind, depth_boundary, open_index| ValueTransferEndpoint {
        kind,
        site: port_site.clone(),
        written_operand: Some(written.clone()),
        place: None,
        callee: operand.callee.clone(),
        ordinal: operand.ordinal,
        depth_boundary,
        open_index,
    };
    CodeQueryValueTransfer {
        transfer_id: String::new(),
        procedure: procedure.clone(),
        direction: ValueTransferDirection::Downstream,
        port,
        depth_requested: depth,
        selected_port: ValueTransferSelectedPort {
            kind: operand.kind,
            site: port_site.clone(),
            written_operand: written.clone(),
            place: None,
            callee: operand.callee.clone(),
            ordinal: operand.ordinal,
        },
        source: endpoint(
            if port == ValueTransferPort::Return {
                ValueTransferEndpointKind::Returned
            } else {
                ValueTransferEndpointKind::Argument
            },
            false,
            None,
        ),
        sink: endpoint(
            if open_index.is_some() {
                ValueTransferEndpointKind::Open
            } else {
                ValueTransferEndpointKind::DepthBoundary
            },
            depth == 0 && open_index.is_none(),
            open_index,
        ),
        transfers: Vec::new(),
        transfers_truncated: false,
        guards: parts.guards.clone(),
        collapsed_branches: parts.collapsed_branches.clone(),
        alternatives,
        route_count: parts.route_count,
        loops: parts.loops.clone(),
        feasibility: parts.feasibility,
        proof: if !open.is_empty() {
            ValueTransferProof::OpenPrefix
        } else {
            ValueTransferProof::Closed
        },
        complete: open.is_empty(),
        open,
        call_frames: Vec::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn project_return<'s, 'q>(
    run: ExitRun<'_, '_, '_, 's, 'q>,
    ambient: &Ambient<'_>,
    account: &super::super::semantic::GuardedPathsResidentAccount<'s, 'q>,
    language: &'static str,
    procedure: &SemanticProcedureValue,
    budget: &mut CodeQueryExecutionBudget,
    limits: CodeQueryExecutionLimits,
    depth: u8,
    ports: &PortOperands,
    port: ValueTransferPort,
) -> Vec<PipelineValue> {
    let ExitRun {
        report,
        engine,
        summary,
        path,
        mut classification,
    } = run;
    let procedure_id = summary
        .reference
        .procedure_id
        .as_deref()
        .expect("procedure identity");
    let cap = limits
        .max_pipeline_rows
        .saturating_sub(budget.pipeline_rows)
        .saturating_add(1);
    let mut rows = Vec::new();
    'events: for facts in &summary.events {
        if facts.kind
            != if port == ValueTransferPort::Return {
                GuardedPathEventKind::Return
            } else {
                GuardedPathEventKind::Call
            }
        {
            continue;
        }
        let Some(detail) = &facts.detail else {
            continue;
        };
        if detail.record.exit_or_panic_origin.as_deref() == Some("fallthrough") {
            continue;
        }
        for parts in &detail.parts {
            if parts.anchor {
                continue;
            }
            let missing = PortOperand {
                kind: ValueTransferSelectedPortKind::Return,
                written: None,
                site: None,
                span: None,
                callee: None,
                ordinal: None,
                call: None,
            };
            let selected: Vec<_> = if port == ValueTransferPort::Return {
                let Some(payload) = &parts.payload else {
                    report.budget(
                        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                        budget_prose!("value-transfers could not retain a payload for an event"),
                        exhausted_root(
                            path.clone(),
                            procedure.wire_id(),
                            "guarded_paths/retained_bytes",
                            0,
                            0,
                        ),
                    );
                    continue;
                };
                let operand = ports
                    .get(&(facts.point, facts.index))
                    .and_then(|items| items.first())
                    .unwrap_or(&missing);
                // One row per returned operand: the leaves of a constructor
                // built from it all name this operand and this route, so rows
                // per leaf would differ only in id.
                super::value_transfers::leaves(payload, port)
                    .next()
                    .map(|leaf| (leaf.ordinal() as usize, operand))
                    .into_iter()
                    .collect()
            } else {
                ports
                    .get(&(facts.point, facts.index))
                    .into_iter()
                    .flatten()
                    .enumerate()
                    .collect()
            };
            for (ordinal, operand) in selected {
                let mut row = port_row(
                    &summary.reference,
                    &detail.record,
                    parts,
                    operand,
                    depth,
                    port,
                );
                if port == ValueTransferPort::Return
                    && let Some(outcome) = parts
                        .payload
                        .as_ref()
                        .and_then(|payload| payload.outcome.as_ref())
                {
                    row.selected_port.written_operand = outcome.written.clone();
                    row.source.written_operand = Some(outcome.written.clone());
                    row.sink.written_operand = Some(outcome.written.clone());
                }
                let mut digest =
                    LengthDelimitedDigest::new(b"bifrost.code_query.value_transfer.v1");
                digest.push(procedure_id.as_bytes());
                digest.push(
                    detail
                        .record
                        .point_id
                        .as_deref()
                        .expect("return point")
                        .as_bytes(),
                );
                digest.push(&u64::from(facts.index).to_le_bytes());
                engine.push_route_identity(&[], parts, &mut digest);
                digest.push(&(ordinal as u64).to_le_bytes());
                push_row_identity(&row, &mut digest);
                row.transfer_id = digest.finish().to_string();
                super::value_transfers::finalize_row(&mut row, &summary.procedure_open, &path);
                if !engine.charge(row_bytes(&row)) {
                    report.budget(
                        CodeQueryDiagnosticCode::ExecutionBudgetExhausted,
                        budget_prose!("value-transfers could not retain a composed row"),
                        exhausted_root(
                            path.clone(),
                            procedure.wire_id(),
                            "guarded_paths/retained_bytes",
                            0,
                            0,
                        ),
                    );
                    continue;
                }
                let mut key = vec![facts.point, facts.index];
                key.extend_from_slice(parts.identity_key());
                key.push(ordinal as u32);
                // An argument above the depth bound is entered by the walk
                // that owns the callees, once the rows are all made.
                let enter = (port == ValueTransferPort::Argument
                    && depth > 0
                    && row.sink.open_index.is_none())
                .then(|| {
                    Some(Enter {
                        call: operand.call?,
                        ordinal: operand.ordinal,
                        site: operand.callee.clone()?,
                    })
                })
                .flatten();
                let open_frames = vec![0; row.open.len()];
                // A returned value above the depth bound continues in the
                // callers, which the walk that owns them finds.
                let returns =
                    port == ValueTransferPort::Return && depth > 0 && row.sink.open_index.is_none();
                rows.push(Draft {
                    key,
                    guard_frames: vec![0; row.guards.len()],
                    step_frames: vec![0; row.transfers.len()],
                    loop_frames: vec![0; row.loops.len()],
                    open_frames,
                    enter,
                    charged: row_bytes(&row),
                    reserved: false,
                    returns,
                    frame_crossings: Vec::new(),
                    frame_callers: Vec::new(),
                    row,
                    // The row's range and hash both come from its selected
                    // port: an argument's own bytes, not the whole call.
                    location: if port == ValueTransferPort::Argument {
                        operand
                            .span
                            .clone()
                            .map(|span| (procedure.file().clone(), span))
                    } else {
                        detail.location.clone()
                    },
                });
                if rows.len() >= cap {
                    break 'events;
                }
            }
        }
    }
    if depth > 0
        && matches!(
            port,
            ValueTransferPort::Argument | ValueTransferPort::Return
        )
    {
        // Only a returned value is followed up into callers; finding them is
        // charged to the query's call budget.
        let discovery = (port == ValueTransferPort::Return).then_some(Discovery {
            budget,
            limits,
            seed_path: &path,
        });
        rows = enter_callees(
            ambient,
            account,
            report,
            procedure,
            depth,
            cap,
            LocalMeter {
                states: 0,
                replay_steps: 0,
            },
            false,
            rows,
            &mut classification,
            engine,
            discovery,
        );
    }
    rows.sort_by(|a, b| a.key.cmp(&b.key));
    emit_rows(
        report,
        engine.truncation,
        classification,
        path.clone(),
        language,
        procedure,
        budget,
        limits,
        rows,
    )
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::inline_project::InlineTestProject;
    use super::*;
    use crate::analyzer::AnalyzerConfig;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn downstream_heap_borrow_in_branch_opens_the_trace() {
        let source = "struct S { field: i32 } fn f(s: &mut S, flag: bool, value: i32) -> i32 { s.field = value; if flag { let _borrow = &mut *s; } s.field }";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows.iter().any(|row| row.selected_port.kind
                == ValueTransferSelectedPortKind::WriteField
                && !row.complete
                && row
                    .open
                    .iter()
                    .any(|open| open.detail.contains("heap_address_escape")
                        || open.detail.contains("heap_binding_rebound_or_escaped"))),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .filter(
                    |row| row.selected_port.kind == ValueTransferSelectedPortKind::WriteField
                        && row.sink.kind == ValueTransferEndpointKind::Read
                        && row.complete
                )
                .all(
                    |row| row.guards.iter().any(|guard| guard.polarity == Some(false))
                        && row.alternatives.is_empty()
                ),
            "closed reads must exclude the borrowing arm: {rows:?}"
        );
    }

    #[test]
    fn downstream_opaque_macro_in_branch_opens_the_trace() {
        let source = "macro_rules! opaque { () => {} } fn f(x: i32, flag: bool) -> i32 { if flag { opaque!(); } x }";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows.iter().any(|row| !row.complete
                && row
                    .open
                    .iter()
                    .any(|open| open.detail.contains("macro_expansion_unmodeled"))),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .filter(|row| row.selected_port.written_operand == "x"
                    && row.sink.kind == ValueTransferEndpointKind::Returned
                    && row.complete)
                .all(
                    |row| row.guards.iter().any(|guard| guard.polarity == Some(false))
                        && row.alternatives.is_empty()
                ),
            "closed returns must exclude the macro arm: {rows:?}"
        );
    }

    #[test]
    fn downstream_argument_cap_ignores_raise_events() {
        RAISE_ARGUMENTS_FOR_TEST.with(|count| count.set(0));
        let project = InlineTestProject::with_language(Language::Rust)
            .file("Cargo.toml", "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
            .file("src/lib.rs", "fn f(flag: bool) { assert!(flag, \"bad {}\", 3); sink(1, 2, 3); } fn sink(_: i32, _: i32, _: i32) {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(r#"(value-transfers :direction downstream :port argument :depth 0 (procedure-of (function :name "f")))"#).unwrap();
        let response = execute_workspace_request_with_limits(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits {
                max_pipeline_rows: 3,
                ..CodeQueryExecutionLimits::default()
            },
        );
        let result = response.result().unwrap();
        assert!(
            RAISE_ARGUMENTS_FOR_TEST.with(|count| count.get()) > 0,
            "fixture must contain a Raise invoke with IR arguments"
        );
        let rows: Vec<_> = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::ValueTransfer { value } => Some(value),
                _ => None,
            })
            .collect();
        assert_eq!(rows.len(), 1, "{result:?}");
        assert_eq!(rows[0].selected_port.ordinal, Some(0));
        assert_eq!(rows[0].selected_port.written_operand, "1");
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::PipelineBudgetExhausted),
            "{result:?}"
        );
    }

    /// One consumer after 40 unused formals and a long body: a family is
    /// replayed once for all the formals, not once per formal.
    fn replay_of_unused_formals(
        limit: usize,
    ) -> (
        Vec<CodeQueryValueTransfer>,
        Vec<(CodeQueryDiagnosticCode, Incompleteness)>,
    ) {
        let formals = (0..40)
            .map(|i| format!("_p{i}: i32"))
            .collect::<Vec<_>>()
            .join(", ");
        let body = (0..30)
            .map(|i| format!("let _v{i} = {i}; "))
            .collect::<String>();
        let source = format!("fn f({formals}) -> i32 {{ {body} _p0 }}");
        LOCAL_WORK_LIMIT_FOR_TEST.with(|cell| cell.set(limit));
        REPLAY_CUT_FOR_TEST.with(|flag| flag.set(false));
        let result = query(
            &source,
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        LOCAL_WORK_LIMIT_FOR_TEST.with(|cell| cell.set(usize::MAX));
        result
    }

    #[test]
    fn downstream_replay_of_unused_formals_is_not_per_formal() {
        let (rows, diagnostics) = replay_of_unused_formals(6000);
        assert!(
            !REPLAY_CUT_FOR_TEST.with(|flag| flag.get()),
            "one replay of the path must fit the allowance"
        );
        assert!(
            rows.iter()
                .any(|row| row.sink.kind == ValueTransferEndpointKind::Returned && row.complete),
            "{rows:?}"
        );
        assert!(
            !diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_replay_of_unused_formals_is_bounded() {
        let (rows, diagnostics) = replay_of_unused_formals(700);
        assert!(
            REPLAY_CUT_FOR_TEST.with(|flag| flag.get()),
            "replay cut must run"
        );
        assert!(rows.iter().all(|row| !row.complete), "{rows:?}");
        assert!(
            diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_ownership_gap_makes_the_result_incomplete() {
        // The ownership-transfer gap has no structured shape that singles it
        // out, so it is not allow-listed: x keeps its rows but they end open at
        // the gap and the result reports it.
        let sexp = r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#;
        let (rows, _) = query("fn f(x: i32, s: String) -> i32 { let moved = s; x }", sexp);
        assert!(
            rows.iter()
                .any(|row| row.selected_port.written_operand == "x: i32"),
            "{rows:?}"
        );
        assert!(
            rows.iter()
                .filter(|row| row.selected_port.written_operand == "x: i32")
                .all(|row| row.sink.kind != ValueTransferEndpointKind::Returned || !row.complete),
            "{rows:?}"
        );
        let (messages, completion) =
            diagnostic_messages("fn f(x: i32, s: String) -> i32 { let moved = s; x }", sexp);
        assert!(
            messages
                .iter()
                .any(|message| message.contains("semantic_gap:")),
            "{messages:?}"
        );
        assert_ne!(completion, "complete");
    }

    #[test]
    fn downstream_long_straight_line_body_completes() {
        let body = (0..300)
            .map(|i| format!("let _v{i} = {i}; "))
            .collect::<String>();
        let (rows, diagnostics) = query(
            &format!("fn f(x: i32) -> i32 {{ {body} x }}"),
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows.iter()
                .any(|row| row.sink.kind == ValueTransferEndpointKind::Returned && row.complete),
            "{rows:?}"
        );
        assert!(
            !diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    fn diagnostic_messages(source: &str, sexp: &str) -> (Vec<String>, String) {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(sexp).unwrap();
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        let result = response.result().unwrap();
        (
            result
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.message().to_string())
                .collect(),
            result.completion().kind_label().to_owned(),
        )
    }

    #[test]
    fn downstream_open_gap_makes_every_port_incomplete() {
        // Destructuring assignment lowers to live gaps and no write of x or y.
        let source = "fn f(p: (i32, i32), mut x: i32, mut y: i32) -> i32 { (x, y) = p; 0 }";
        for port in ["input", "write", "argument", "return"] {
            let (messages, completion) = diagnostic_messages(
                source,
                &format!(
                    r#"(value-transfers :direction downstream :port {port} :depth 0 (procedure-of (function :name "f")))"#
                ),
            );
            assert!(
                messages
                    .iter()
                    .any(|message| message.contains("semantic_gap:")),
                "{port}: {messages:?}"
            );
            assert_ne!(completion, "complete", "{port}");
        }
        // An implicit call has no call site, so no argument port can name it.
        let (messages, completion) = diagnostic_messages(
            "async fn f(g: impl std::future::Future<Output = i32>) -> i32 { g.await }",
            r#"(value-transfers :direction downstream :port argument :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            messages
                .iter()
                .any(|message| message.contains("semantic_gap:")),
            "{messages:?}"
        );
        assert_ne!(completion, "complete");
    }

    #[test]
    fn downstream_allow_listed_gaps_leave_the_result_complete() {
        let input = r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#;
        let argument = r#"(value-transfers :direction downstream :port argument :depth 0 (procedure-of (function :name "f")))"#;
        // An omitted implicit destructor of a local.
        let (messages, completion) =
            diagnostic_messages("fn f(x: i32) -> i32 { let _s = String::new(); x }", input);
        assert!(
            !messages
                .iter()
                .any(|message| message.contains("semantic_gap:")),
            "{messages:?}"
        );
        assert_eq!(completion, "complete", "{messages:?}");
        // The dispatch refinement of an existing call site.
        let (messages, completion) = diagnostic_messages(
            "fn f(a: i32) -> i32 { g(a) } fn g(a: i32) -> i32 { a }",
            argument,
        );
        assert!(
            !messages
                .iter()
                .any(|message| message.contains("semantic_gap:")),
            "{messages:?}"
        );
        assert_eq!(completion, "complete", "{messages:?}");
    }

    #[test]
    fn downstream_reverse_reach_is_charged_to_the_allowance() {
        // Many consumers in a long body: every distinct target point builds a
        // reachability table over all points, so the tables alone must stop the
        // loop once the allowance is spent.
        let consumers = (0..10)
            .map(|i| format!("let _a{i} = x; "))
            .collect::<String>();
        let filler = (0..200)
            .map(|i| format!("let _b{i} = {i}; "))
            .collect::<String>();
        let source = format!("fn f(x: i32) -> i32 {{ {consumers}{filler} x }}");
        let sexp = r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#;
        REACH_TABLES_FOR_TEST.with(|count| count.set(0));
        let _ = query(&source, sexp);
        let free = REACH_TABLES_FOR_TEST.with(|count| count.get());
        REACH_TABLES_FOR_TEST.with(|count| count.set(0));
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(2000));
        let (_, diagnostics) = query(&source, sexp);
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        let bounded = REACH_TABLES_FOR_TEST.with(|count| count.get());
        // About 500 points per table: 2000 units admit only a few tables.
        assert!(
            (1..=5).contains(&bounded) && bounded < free,
            "{bounded} vs {free}"
        );
        assert!(
            diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_wide_destructuring_reports_every_binder() {
        let width = 40;
        let types = vec!["i32"; width].join(", ");
        let binders = (0..width)
            .map(|i| format!("a{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!("fn f(t: ({types})) -> i32 {{ let ({binders}) = t; a0 }}");
        let (rows, diagnostics) = query(
            &source,
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        let ports = rows
            .iter()
            .filter(|row| row.selected_port.kind == ValueTransferSelectedPortKind::WriteLocal)
            .map(|row| row.selected_port.written_operand.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ports.len(), width, "one open port per binder");
        assert!(
            !diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_ref_let_bindings_are_open_write_ports() {
        let (rows, _) = query(
            "fn f() -> i32 { let ref x = 1; let ref mut y = 2; let (ref a, b) = (3, 4); *x + *y + *a + b }",
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        let written: Vec<_> = rows
            .iter()
            .map(|row| row.selected_port.written_operand.as_str())
            .collect();
        for binder in ["x", "y", "a", "b"] {
            assert!(
                rows.iter()
                    .any(|row| row.selected_port.written_operand == binder
                        && row.selected_port.kind == ValueTransferSelectedPortKind::WriteLocal
                        && !row.complete
                        && row
                            .open
                            .iter()
                            .any(|open| open.detail.contains("pattern_binding"))),
                "{binder} must be an open port: {written:?}"
            );
        }
    }

    #[test]
    fn downstream_aggregate_copy_stores_are_not_a_second_write_port() {
        let (rows, _) = query(
            "#[derive(Clone, Copy)] struct P { a: i32, b: i32 } fn f(p: P) -> i32 { let mut q = P { a: 0, b: 0 }; q = p; q.a }",
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        let copies: Vec<_> = rows
            .iter()
            .filter(|row| {
                row.selected_port
                    .site
                    .as_ref()
                    .and_then(|site| site.snippet.as_deref())
                    == Some("q = p")
            })
            .collect();
        assert!(!copies.is_empty(), "{rows:?}");
        assert!(
            copies
                .iter()
                .all(|row| row.selected_port.kind == ValueTransferSelectedPortKind::WriteLocal),
            "{copies:?}"
        );
    }

    #[test]
    fn downstream_evidence_hash_covers_the_selected_port_site() {
        use sha2::{Digest, Sha256};
        let source = "fn f(x: i32) -> i32 { let y = x; sink(x, 2); y } fn sink(_: i32, _: i32) {}";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for port in ["input", "write", "argument"] {
            let query = crate::structural::CodeQuery::from_sexp(&format!(
                r#"(value-transfers :direction downstream :port {port} :depth 0 (procedure-of (function :name "f")))"#
            ))
            .unwrap();
            let detailed = execute_code_query_detailed_eager_index_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
                CodeQueryExecutionLimits::default(),
                None,
            );
            let rows: Vec<_> = detailed
                .result
                .results
                .iter()
                .filter_map(|item| match &item.value {
                    CodeQueryResultValue::ValueTransfer { value } => Some(value),
                    _ => None,
                })
                .collect();
            assert!(!rows.is_empty(), "{port}");
            assert_eq!(rows.len(), detailed.evidence.len(), "{port}");
            for (row, evidence) in rows.iter().zip(&detailed.evidence) {
                let range = row
                    .selected_port
                    .site
                    .as_ref()
                    .and_then(|site| site.range)
                    .expect("port site");
                assert_eq!(range.start_line, 1);
                let expected = &source[range.start_column - 1..range.end_column - 1];
                let span = evidence.byte_span.clone().expect("evidence span");
                assert_eq!(&source[span.clone()], expected, "{port}: {row:?}");
                assert_eq!(
                    evidence.source_slice_sha256,
                    Some(Sha256::digest(expected.as_bytes()).into()),
                    "{port}"
                );
            }
        }
    }

    #[test]
    fn downstream_unused_values_end_in_a_killed_row() {
        // A formal nothing uses, a write overwritten before any use, and a
        // write whose procedure ends first each have a closed `killed` row;
        // a used value has none on the route that uses it.
        let sexp = |port: &str| {
            format!(
                r#"(value-transfers :direction downstream :port {port} :depth 0 (procedure-of (function :name "f")))"#
            )
        };
        let (rows, _) = query(
            "pub fn f(used: i32, unused: i32) -> i32 { let mut a = 1; a = used; let _b = 2; a }",
            &sexp("input"),
        );
        let killed = |rows: &[CodeQueryValueTransfer], operand: &str| {
            rows.iter().any(|row| {
                row.selected_port.written_operand == operand
                    && row.sink.kind == ValueTransferEndpointKind::Killed
                    && row.complete
            })
        };
        assert!(killed(&rows, "unused: i32"), "{rows:?}");
        assert!(!killed(&rows, "used: i32"), "{rows:?}");
        let (rows, _) = query(
            "pub fn f(used: i32, unused: i32) -> i32 { let mut a = 1; a = used; let _b = 2; a }",
            &sexp("write"),
        );
        // `a = 1` is overwritten by `a = used`; `_b` is never used.
        assert!(killed(&rows, "1"), "{rows:?}");
        assert!(killed(&rows, "2"), "{rows:?}");
        assert!(!killed(&rows, "used"), "{rows:?}");
        // An exact store to the same field slot overwrites an unread write.
        let (rows, _) = query(
            "pub struct Cell { pub value: i32 } pub fn f(cell: &mut Cell) -> i32 { cell.value = 1; cell.value = 2; cell.value }",
            &sexp("write"),
        );
        assert!(
            rows.iter().any(|row| row.selected_port.kind
                == ValueTransferSelectedPortKind::WriteField
                && row.sink.kind == ValueTransferEndpointKind::Killed
                && row.sink.written_operand.as_deref() == Some("cell.value = 2")),
            "{rows:?}"
        );
        // A read between the two stores uses the first.
        let (rows, _) = query(
            "pub struct Cell { pub value: i32 } pub fn f(cell: &mut Cell) -> i32 { cell.value = 1; let seen = cell.value; cell.value = 2; seen }",
            &sexp("write"),
        );
        assert!(
            rows.iter()
                .all(|row| row.sink.kind != ValueTransferEndpointKind::Killed
                    || row.selected_port.kind != ValueTransferSelectedPortKind::WriteField),
            "{rows:?}"
        );
    }

    #[test]
    fn downstream_a_constructor_return_is_one_row_per_operand() {
        let (rows, _) = query(
            "pub struct P { pub a: i32, pub b: i32, pub c: i32 } pub fn f(x: i32, y: i32) -> P { P { a: x, b: y, c: 0 } }",
            r#"(value-transfers :direction downstream :port return :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(!rows.is_empty(), "{rows:?}");
        let mut keys: Vec<_> = rows
            .iter()
            .map(|row| {
                (
                    row.selected_port.site.as_ref().and_then(|site| site.range),
                    row.route_count,
                )
            })
            .collect();
        let total = keys.len();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), total, "rows differing only in id: {rows:?}");
    }

    #[test]
    fn downstream_transfer_cap_at_a_field_load_emits_the_truncated_row() {
        // The load of the stored field is a step of the slot trace: at the cap
        // the trace stops with its own truncated row, not silently.
        TRANSFER_LIMIT_FOR_TEST.with(|limit| limit.set(0));
        let source = "pub struct Cell { pub value: i32 } pub fn f(cell: &mut Cell, v: i32) -> i32 { cell.value = v; let a = cell.value; a }";
        let sexp = r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#;
        let (rows, diagnostics) = query(source, sexp);
        TRANSFER_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        assert!(
            rows.iter().any(|row| row.selected_port.kind
                == ValueTransferSelectedPortKind::WriteField
                && row.transfers_truncated
                && !row.complete
                && row
                    .open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)),
            "{rows:?}"
        );
        assert!(
            diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_recurrence_scan_is_charged_to_the_meter() {
        // Many formals reach the loop header, and each is checked against every
        // member of a large loop: that work is on the meter.
        let formals = (0..20)
            .map(|i| format!("a{i}: i32"))
            .collect::<Vec<_>>()
            .join(", ");
        let body = (0..60)
            .map(|i| format!("let _t{i} = {i}; "))
            .collect::<String>();
        let source = format!(
            "pub fn f({formals}, mut n: i32) -> i32 {{ while n > 0 {{ {body} n -= 1; }} n }}"
        );
        super::super::consumers::REPLAY_WORK_FOR_TEST.with(|total| total.set(0));
        let _ = query(
            &source,
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        let spent = super::super::consumers::REPLAY_WORK_FOR_TEST.with(|total| total.get());
        // At least the loop's 60 statements once per formal at the header.
        assert!(spent >= 20 * 60, "{spent}");
    }

    #[test]
    fn downstream_overwritten_binding_is_not_watched_any_more() {
        // `x` is copied into `y`, then overwritten, then tested by a branch: the
        // test is no use of the old trace, so the surviving copy `y` reaches the
        // exit unused and the formal ends in a killed row.
        let (rows, _) = query(
            "pub fn f(mut x: bool) -> i32 { let _y = x; x = false; if x { 1 } else { 2 } }",
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows.iter()
                .any(|row| row.selected_port.written_operand == "mut x: bool"
                    && row.sink.kind == ValueTransferEndpointKind::Killed),
            "{rows:?}"
        );
    }

    #[test]
    fn downstream_an_untraceable_write_is_one_open_row_across_routes() {
        let (rows, _) = query(
            "pub fn f(flag: bool, p: (i32, i32)) -> i32 { let mut t = 0; if flag { t = 1; } let (a, b) = p; t }",
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        for binder in ["a", "b"] {
            let open = rows
                .iter()
                .filter(|row| {
                    row.selected_port.written_operand == binder
                        && row.sink.kind == ValueTransferEndpointKind::Open
                })
                .count();
            assert_eq!(open, 1, "{binder}: {rows:?}");
        }
    }

    #[test]
    fn downstream_cancelled_reverse_reach_is_cancellation() {
        CANCEL_REVERSE_FOR_TEST.with(|flag| flag.set(true));
        let (_, diagnostics) = query(
            "fn f(x: i32) -> i32 { x }",
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)),
            "{diagnostics:?}"
        );
        assert!(
            !diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    // A caller the workspace enumeration cannot reach as an exact semantic
    // call (here a call only inside a macro_rules expansion) opens at that
    // call: no `return_result` step is invented for it. The same stop shape
    // covers a result `call_result_source` cannot map, which ordinary Rust
    // calls do not reach: every one carries a normal continuation event.
    #[test]
    fn incoming_unenumerable_caller_opens_without_return_result() {
        let (rows, _) = query(
            "fn seed(x: i32) -> i32 { x } macro_rules! callseed { ($v:expr) => { seed($v) } } fn user(v: i32) { let _r = callseed!(v); }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert!(!rows.is_empty(), "the seed row stands open: {rows:?}");
        assert!(
            rows.iter().all(|row| !row.complete),
            "an unenumerable caller is never closed: {rows:?}"
        );
        assert!(
            rows.iter().any(|row| row
                .open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::IncompleteCallers)),
            "{rows:?}"
        );
        assert!(
            rows.iter().all(|row| !row
                .transfers
                .iter()
                .any(|step| step.tag == ValueTransferTag::ReturnResult)),
            "{rows:?}"
        );
    }

    // A pub seed can be called from outside the workspace, so zero discovered
    // callers proves nothing; a proven-private seed with none ends closed.
    #[test]
    fn incoming_pub_seed_without_callers_stays_open() {
        let (rows, _) = query(
            "pub fn seed(x: i32) -> i32 { x }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(!rows[0].complete, "{rows:?}");
        assert!(
            rows[0]
                .open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::IncompleteCallers
                    && open.detail.contains("pub")),
            "{rows:?}"
        );
        let (rows, _) = query(
            "fn seed(x: i32) -> i32 { x }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].complete, "{rows:?}");
        assert_eq!(
            rows[0].sink.kind,
            ValueTransferEndpointKind::Returned,
            "{rows:?}"
        );
    }

    // A private Rust seed can still be exported past the workspace
    // (`extern` ABI, `#[unsafe(no_mangle)]`): signature metadata does not
    // record either, so the return stays open. An inert attribute does not
    // export it, and the return ends closed.
    #[test]
    fn incoming_exported_private_seed_stays_open() {
        let (rows, _) = query(
            "#[unsafe(no_mangle)] extern \"C\" fn seed(x: i32) -> i32 { x }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(!rows[0].complete, "{rows:?}");
        assert!(
            rows[0]
                .open
                .iter()
                .any(|open| open.kind == GuardedPathOpenKind::IncompleteCallers),
            "{rows:?}"
        );
        let (rows, _) = query(
            "#[inline] fn seed(x: i32) -> i32 { x }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert!(rows[0].complete, "{rows:?}");
        assert_eq!(
            rows[0].sink.kind,
            ValueTransferEndpointKind::Returned,
            "{rows:?}"
        );
    }

    // A caller edge whose transfer is partial (an argument conversion that may
    // run user code) opens at that call with no `return_result` step.
    #[test]
    fn incoming_partial_caller_edge_opens_without_return_result() {
        let source = "struct W(i32); impl std::ops::Deref for W { type Target = i32; fn deref(&self) -> &i32 { &self.0 } } fn seed(x: &i32) -> i32 { *x } fn user(w: W) -> i32 { seed(&w) }";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert!(!rows.is_empty(), "{rows:?}");
        assert!(
            rows.iter().any(|row| row
                .open
                .iter()
                .any(|open| open.detail.contains("the transfer is partial"))),
            "{rows:?}"
        );
        assert!(
            rows.iter().all(|row| !row
                .transfers
                .iter()
                .any(|step| step.tag == ValueTransferTag::ReturnResult)),
            "{rows:?}"
        );
    }

    // A cancellation while following a returned value into its callers returns
    // no rows at all, under the query's own cancellation.
    #[test]
    fn incoming_cancellation_returns_no_rows() {
        CANCEL_REVERSE_FOR_TEST.with(|flag| flag.set(true));
        let (rows, diagnostics) = query(
            "fn seed(x: i32) -> i32 { x } fn user(v: i32) -> i32 { seed(v) }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert!(rows.is_empty(), "{rows:?}");
        assert!(
            diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_caller_discovery_cancellation_returns_no_rows() {
        super::super::value_transfers_downstream_interproc::CANCEL_CALLER_DISCOVERY
            .with(|flag| flag.set(true));
        let (rows, diagnostics) = query(
            "fn seed(x: i32) -> i32 { x } fn user(v: i32) -> i32 { seed(v) }",
            r#"(value-transfers :direction downstream :port return :depth 1 (procedure-of (function :name "seed")))"#,
        );
        assert!(rows.is_empty(), "{rows:?}");
        assert!(
            diagnostics.iter().any(|(_, cause)| *cause
                == Incompleteness::Operational(DiagnosticExecutionCause::Cancelled)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_no_formals_skips_witness_walk() {
        let branches = "if opaque() {} ".repeat(20);
        let source = format!("fn opaque() -> bool {{ true }} fn f() {{ {branches} }}");
        LOCAL_PROJECTIONS_FOR_TEST.with(|count| count.set(0));
        LOCAL_WALKS_FOR_TEST.with(|count| count.set(0));
        let (rows, _) = query(
            &source,
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(rows.is_empty());
        assert_eq!(LOCAL_PROJECTIONS_FOR_TEST.with(|count| count.get()), 1);
        assert_eq!(LOCAL_WALKS_FOR_TEST.with(|count| count.get()), 0);
    }

    #[test]
    fn downstream_witness_work_cut_reports_open_budget() {
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(800));
        LOCAL_WALKS_FOR_TEST.with(|count| count.set(0));
        let source = format!(
            "fn f(x: i32, flag: bool) -> i32 {{ {} x }}",
            "if flag { let _y = x; } ".repeat(20)
        );
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#).unwrap();
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        let result = response.result().unwrap();
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        assert!(LOCAL_WALKS_FOR_TEST.with(|count| count.get()) > 0);
        assert!(result.results.is_empty(), "{result:?}");
        assert_ne!(result.completion().kind_label(), "complete");
        assert!(
            result.diagnostics.iter().any(|d| d.code()
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && d.incompleteness()
                    == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
                && d.message().contains("Input at")),
            "{result:?}"
        );
    }

    #[test]
    fn downstream_witness_work_cut_preserves_open_prefix() {
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(5000));
        let source = format!(
            "fn f(x: i32, flag: bool) -> i32 {{ let initial = x; {} initial }}",
            "if flag { let _y = x; } ".repeat(20)
        );
        let (rows, diagnostics) = query(
            &source,
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        assert!(
            rows.iter().any(|row| !row.complete
                && row
                    .open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)),
            "{rows:?}"
        );
        assert!(
            diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
        // The same stop is never also a content gap (#12410).
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(5000));
        let (messages, _) = diagnostic_messages(
            &source,
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        assert!(
            messages
                .iter()
                .any(|message| message.contains("witness work limit")),
            "{messages:?}"
        );
        assert!(
            !messages
                .iter()
                .any(|message| message.contains("BudgetExceeded")),
            "{messages:?}"
        );
    }

    #[test]
    fn downstream_argument_cap_keeps_first_argument() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "fn f() { sink(1, 2, 3); } fn sink(_: i32, _: i32, _: i32) {}",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(r#"(value-transfers :direction downstream :port argument :depth 0 (procedure-of (function :name "f")))"#).unwrap();
        let response = execute_workspace_request_with_limits(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
            CodeQueryExecutionLimits {
                max_pipeline_rows: 3,
                ..CodeQueryExecutionLimits::default()
            },
        );
        let result = response.result().unwrap();
        let rows: Vec<_> = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::ValueTransfer { value } => Some(value),
                _ => None,
            })
            .collect();
        assert_eq!(rows.len(), 1, "{result:?}");
        assert_eq!(rows[0].selected_port.ordinal, Some(0));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|d| d.code() == CodeQueryDiagnosticCode::PipelineBudgetExhausted),
            "{result:?}"
        );
        assert!(
            result
                .diagnostics
                .iter()
                .all(|d| !d.message().contains("resident admission")),
            "{result:?}"
        );
    }

    fn query(
        source: &str,
        sexp: &str,
    ) -> (
        Vec<CodeQueryValueTransfer>,
        Vec<(CodeQueryDiagnosticCode, Incompleteness)>,
    ) {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(sexp).unwrap();
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        let result = response.result().unwrap();
        let rows = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::ValueTransfer { value } => Some((**value).clone()),
                _ => None,
            })
            .collect();
        let diagnostics = result
            .diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code(), diagnostic.incompleteness()))
            .collect();
        (rows, diagnostics)
    }

    #[test]
    fn downstream_transfer_cap_reports_operational_budget() {
        TRANSFER_LIMIT_FOR_TEST.with(|limit| limit.set(1));
        let (rows, diagnostics) = query(
            "fn f(x: i32) -> i32 { let a = x; let b = a; b }",
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        TRANSFER_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        assert!(
            rows.iter().any(|row| row.transfers_truncated
                && !row.complete
                && row
                    .open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)),
            "{rows:?}"
        );
        assert!(
            diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn downstream_recurrence_uses_a_witnessed_cycle() {
        let (rows, _) = query(
            "fn f(value: i32, flag: bool) -> i32 { while flag {} value }",
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows.iter()
                .any(|row| row.sink.kind == ValueTransferEndpointKind::Recurrence
                    && row.route_count > 0
                    && !row.loops.is_empty()
                    && !row.complete),
            "{rows:?}"
        );
    }

    #[test]
    fn downstream_heap_alias_requires_the_same_binding() {
        let source = "struct S { field: i32 }\nstruct T { child: S }\nstruct Tuple(i32);\nfn direct(s: &mut S, v: i32) -> i32 { s.field = v; s.field }\nfn nested(t: &mut T, v: i32) -> i32 { t.child.field = v; t.child.field }\nfn tuple(t: &mut Tuple, v: i32) -> i32 { t.0 = v; t.0 }\nfn ambiguous(s: &mut S, t: &mut S, v: i32) -> i32 { s.field = v; t.field = 1; s.field }";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name/regex "^(direct|nested|tuple|ambiguous)$")))"#,
        );
        assert!(
            rows.iter().any(|row| row.procedure.name == "direct"
                && row.selected_port.kind == ValueTransferSelectedPortKind::WriteField
                && row.sink.kind == ValueTransferEndpointKind::Read
                && row.complete),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|row| row.procedure.name == "ambiguous"
                && row.sink.kind == ValueTransferEndpointKind::Open
                && !row.complete
                && row
                    .open
                    .iter()
                    .any(|open| open.detail.contains("ambiguous_heap_write"))),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|row| row.procedure.name == "nested"
                && row.complete
                && row.transfers.iter().any(|step| step.tag
                    == brokk_bifrost_rql_api::structural::results::ValueTransferTag::Read
                    && step.path == ["child", "field"])),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|row| row.procedure.name == "tuple"),
            "tuple write path must run: {rows:?}"
        );
        assert!(
            rows.iter()
                .filter(|row| row.procedure.name == "tuple")
                .all(|row| row.selected_port.place.is_none()),
            "tuple projection is not a named-field ContractPlace: {rows:?}"
        );
    }

    #[test]
    fn downstream_order_and_ids_are_repeatable() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "fn f(x: i32, flag: bool) -> i32 { let a = x; if flag { a } else { x } }",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (function :name "f")))"#).unwrap();
        let run = || {
            let response = execute_workspace_request(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::default(),
                &query,
            );
            response
                .result()
                .unwrap()
                .results
                .iter()
                .filter_map(|item| match &item.value {
                    CodeQueryResultValue::ValueTransfer { value } => {
                        Some(value.transfer_id.clone())
                    }
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let first = run();
        assert!(!first.is_empty());
        assert_eq!(first, run());
        let mut ids = first.clone();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(
            ids.len(),
            first.len(),
            "distinct rows must have distinct identities"
        );
    }
    #[test]
    fn downstream_declarations_use_ir_boundaries_and_sorted_open_indices() {
        let source = "fn destruct(pair: (i32, i32)) -> i32 { let (left, right) = pair; left + right }\nfn let_else(option: Option<i32>) -> i32 { let Some(value) = option else { return 0 }; value }\nfn wildcard(v: i32) -> i32 {\n let _ = v;\n let mut copy = 0;\n copy = v;\n copy\n}";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name/regex "^(destruct|let_else|wildcard)$")))"#,
        );
        let patterns: Vec<_> = rows
            .iter()
            .filter(|row| {
                row.procedure.name == "destruct"
                    && row.open.iter().any(|open| open.detail == "pattern_binding")
            })
            .collect();
        assert_eq!(patterns.len(), 2, "one open port per bound local: {rows:?}");
        assert!(
            patterns
                .iter()
                .all(|row| !row.complete && row.route_count > 0)
        );
        let mut bindings: Vec<_> = patterns
            .iter()
            .map(|row| {
                let name = row.selected_port.written_operand.as_str();
                let range = row.selected_port.site.as_ref().unwrap().range.unwrap();
                assert_eq!(range.end_column - range.start_column, name.len());
                (name, range.start_column)
            })
            .collect();
        bindings.sort_unstable();
        assert_eq!(
            bindings.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            ["left", "right"]
        );
        assert_ne!(bindings[0].1, bindings[1].1);
        assert!(
            rows.iter().any(|row| row.procedure.name == "let_else"
                && !row.guards.is_empty()
                && row.open.iter().any(|open| open.detail == "pattern_binding")),
            "{rows:?}"
        );
        let wildcard: Vec<_> = rows
            .iter()
            .filter(|row| row.procedure.name == "wildcard")
            .collect();
        assert!(!wildcard.is_empty(), "the production write path must run");
        assert!(
            wildcard.iter().all(|row| row
                .selected_port
                .site
                .as_ref()
                .and_then(|site| site.range)
                .is_some_and(|range| range.start_line != 4)),
            "bindingless pattern must not be a port: {wildcard:?}"
        );
        for row in patterns {
            let index = row
                .sink
                .open_index
                .expect("pattern sink has an open frontier") as usize;
            assert_eq!(
                row.open[index].kind,
                GuardedPathOpenKind::WriteOriginUnclassified
            );
            assert_eq!(row.open[index].detail, "pattern_binding");
            assert!(
                row.open
                    .windows(2)
                    .all(|pair| (pair[0].kind as u8, &pair[0].detail)
                        <= (pair[1].kind as u8, &pair[1].detail))
            );
        }
    }

    #[test]
    fn untyped_closure_formal_is_a_closed_input() {
        let (rows, _) = query(
            "fn f() -> i32 { let apply = |x| x; apply(1) }",
            r#"(value-transfers :direction downstream :port input :depth 0 (procedure-of (inside (function :name "f") (lambda))))"#,
        );
        assert!(
            rows.iter().any(
                |row| row.selected_port.kind == ValueTransferSelectedPortKind::Formal
                    && row.selected_port.written_operand == "x"
                    && row.proof == ValueTransferProof::Closed
                    && row.complete
            ),
            "{rows:?}"
        );
    }
    #[test]
    fn argument_and_receiver_sites_are_expression_spans() {
        let source = "struct S; impl S { fn m(&mut self, _: i32) {} } fn f(s: &mut S, value: i32) { s.m(value); }";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port argument :depth 0 (procedure-of (function :name "f")))"#,
        );
        for (kind, snippet, ordinal) in [
            (ValueTransferSelectedPortKind::Receiver, "s", None),
            (ValueTransferSelectedPortKind::Argument, "value", Some(0)),
        ] {
            let row = rows
                .iter()
                .find(|row| row.selected_port.kind == kind)
                .unwrap_or_else(|| panic!("missing {kind:?}: {rows:?}"));
            let site = row
                .selected_port
                .site
                .as_ref()
                .expect("actual expression site");
            let call = row.selected_port.callee.as_ref().expect("call site");
            assert_eq!(site.snippet.as_deref(), Some(snippet));
            assert_ne!(
                site.range, call.range,
                "operand span must not be the call span"
            );
            assert_eq!(row.selected_port.ordinal, ordinal);
            assert_eq!(row.sink.site.as_ref(), Some(site));
            assert_eq!(row.sink.ordinal, ordinal);
            assert!(row.sink.depth_boundary, "{row:?}");
        }
    }
    #[test]
    fn write_inside_cycle_keeps_later_iterations_open() {
        let (rows, _) = query(
            "fn f(mut x: i32) { loop { let y = x; x = y; } }",
            r#"(value-transfers :direction downstream :port write :depth 0 (procedure-of (function :name "f")))"#,
        );
        assert!(
            rows.iter().any(|row| row
                .selected_port
                .site
                .as_ref()
                .and_then(|site| site.snippet.as_deref())
                .is_some_and(|text| text.contains("x = y"))
                && row
                    .open
                    .iter()
                    .any(|open| open.detail == "loop_carried_unmodeled")
                && !row.complete
                && row.route_count > 0),
            "{rows:?}"
        );
    }
    const CHAIN: &str = "fn c(z: i32) -> i32 { z } fn b(y: i32) -> i32 { c(y) } fn a(x: i32, w: i32) { b(x); b(w); }";

    fn chain_query(
        depth: u8,
    ) -> (
        Vec<CodeQueryValueTransfer>,
        Vec<(CodeQueryDiagnosticCode, Incompleteness)>,
    ) {
        query(
            CHAIN,
            &format!(
                r#"(value-transfers :direction downstream :port input :depth {depth} (procedure-of (function :name "a")))"#
            ),
        )
    }

    fn budget_cut(row: &CodeQueryValueTransfer) -> bool {
        row.open
            .iter()
            .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)
    }

    fn operational_budget(diagnostics: &[(CodeQueryDiagnosticCode, Incompleteness)]) -> bool {
        diagnostics.iter().any(|(code, cause)| {
            *code == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)
        })
    }

    #[test]
    fn interproc_exact_row_allowance_is_not_a_cut() {
        let (rows, diagnostics) = chain_query(2);
        assert!(!rows.is_empty() && !rows.iter().any(budget_cut), "{rows:?}");
        assert!(!operational_budget(&diagnostics), "{diagnostics:?}");
        // The rows composed in between are the allowance: holding exactly that
        // many is not a cut, only the refused attempt to add one more is.
        let composed = rows
            .iter()
            .filter(|row| !row.call_frames.is_empty())
            .count();
        assert!(composed > 0, "{rows:?}");
        let held = |allowance: usize| {
            super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
                .with(|limit| limit.set(allowance));
            let out = chain_query(2);
            super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
                .with(|limit| limit.set(super::super::interproc::MAX_CHAINS));
            out
        };
        // `c` is entered once per call of `b`: the composed rows are counted
        // per frame, so find the smallest allowance that gives no cut.
        let exact = (1..=64)
            .find(|allowance| {
                let (rows, diagnostics) = held(*allowance);
                !rows.iter().any(budget_cut) && !operational_budget(&diagnostics)
            })
            .expect("some allowance holds every composed row");
        let (rows, diagnostics) = held(exact - 1);
        assert!(
            exact > 1 && rows.iter().all(budget_cut),
            "{exact}: {rows:?}"
        );
        assert!(operational_budget(&diagnostics), "{diagnostics:?}");
    }

    #[test]
    fn interproc_nested_refusal_marks_every_row_and_stays_operational() {
        super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
            .with(|limit| limit.set(1));
        let (rows, diagnostics) = chain_query(2);
        super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
            .with(|limit| limit.set(super::super::interproc::MAX_CHAINS));
        assert!(!rows.is_empty(), "a refusal never drops every row");
        assert!(
            rows.iter().all(|row| budget_cut(row) && !row.complete),
            "{rows:?}"
        );
        assert!(operational_budget(&diagnostics), "{diagnostics:?}");
        assert!(
            !diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
    }
    #[test]
    fn interproc_refused_composition_keeps_the_caller_prefix() {
        // The allowance refuses the first composition, at the inner call and
        // then at the outer one. The caller prefix was admitted before the
        // refusal, so it stays as the only witness with the walk's cut.
        super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
            .with(|limit| limit.set(0));
        let (rows, diagnostics) = chain_query(2);
        super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
            .with(|limit| limit.set(super::super::interproc::MAX_CHAINS));
        // The first refused composition is the `b(x)` call; its caller prefix
        // is the only witness of that call and must survive the refusal.
        let prefix = rows
            .iter()
            .find(|row| {
                row.sink
                    .site
                    .as_ref()
                    .and_then(|site| site.snippet.as_deref())
                    == Some("x")
            })
            .expect("the refused call's caller prefix is kept");
        assert!(prefix.call_frames.is_empty(), "{prefix:?}");
        assert!(budget_cut(prefix) && !prefix.complete, "{prefix:?}");
        assert!(rows.iter().all(budget_cut), "{rows:?}");
        assert!(operational_budget(&diagnostics), "{diagnostics:?}");
    }

    #[test]
    #[hardwon(
        "40fedac3f3d2: a halted downstream walk cleared an argument's pending call without opening its sink"
    )]
    fn interproc_stopped_argument_prefix_opens_its_sink() {
        // The allowance refuses the first composition and halts the walk: the
        // refused prefix and the argument rows skipped after it each stopped
        // before entering a callee while depth remained, so their sinks are the
        // stop, never a closed depth boundary.
        super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
            .with(|limit| limit.set(0));
        let (rows, diagnostics) = query(
            "fn callee(x: i32) -> i32 { x } fn caller(a: i32, b: i32) { callee(a); callee(b); }",
            r#"(value-transfers :direction downstream :port argument :depth 1 (procedure-of (function :name "caller")))"#,
        );
        super::super::value_transfers_downstream_interproc::ROW_ALLOWANCE
            .with(|limit| limit.set(super::super::interproc::MAX_CHAINS));
        assert!(
            !rows.is_empty(),
            "the prefixes of both calls survive: {diagnostics:?}"
        );
        for row in &rows {
            assert_eq!(row.proof, ValueTransferProof::OpenPrefix, "{row:?}");
            assert_eq!(row.sink.kind, ValueTransferEndpointKind::Open, "{row:?}");
            assert!(!row.sink.depth_boundary, "{row:?}");
            let index = row
                .sink
                .open_index
                .expect("the stopped sink names the frontier") as usize;
            assert_eq!(
                row.open[index].kind,
                GuardedPathOpenKind::BudgetExceeded,
                "{row:?}"
            );
            assert!(!row.complete, "{row:?}");
        }
    }

    #[test]
    #[hardwon(
        "40fedac3f3d2: the seed work tail charged a second frontier after the walk had reserved for it"
    )]
    fn interproc_seed_work_cut_stop_consumes_the_row_reserve() {
        // The seed's work cut leaves rows that end at a call argument; the walk
        // reserved `CUT_FRONTIER_RESERVE` on each before it stopped. At the
        // exact resident limit those reserves all fit but a second frontier
        // charge would be refused, so every prefix must still come back.
        let source = format!(
            "fn callee(x: i32) -> i32 {{ x }} fn f(a: i32, flag: bool) -> i32 {{ callee(a); callee(a); {} a }}",
            "if flag { let _y = a; } ".repeat(20)
        );
        let sexp = r#"(value-transfers :direction downstream :port input :depth 1 (procedure-of (function :name "f")))"#;
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(2000));
        let (baseline, diagnostics) = query(&source, sexp);
        let reserved = super::super::value_transfers_downstream_interproc::SEED_RESERVED
            .with(|cell| cell.get());
        assert!(
            !baseline.is_empty(),
            "the work cut keeps prefixes: {diagnostics:?}"
        );
        assert!(
            diagnostics.iter().any(|(code, cause)| *code
                == CodeQueryDiagnosticCode::ExecutionBudgetExhausted
                && *cause == Incompleteness::Operational(DiagnosticExecutionCause::Budget)),
            "{diagnostics:?}"
        );
        assert!(reserved > 0, "the seed rows hold their reserve");
        // The resident limit then holds exactly the reserved prefixes: the
        // second charge of the work tail (512 plus the file length) must be
        // refused. Every prefix comes back anyway.
        let extra = 512 + "src/lib.rs".len();
        super::super::value_transfers_downstream_interproc::POST_RESERVE_HEADROOM
            .with(|cell| cell.set(Some(extra - 1)));
        let (rows, _) = query(&source, sexp);
        super::super::value_transfers_downstream_interproc::POST_RESERVE_HEADROOM
            .with(|cell| cell.set(None));
        super::super::super::semantic::GUARDED_PATHS_POOL_BYTES.with(|limit| limit.set(usize::MAX));
        LOCAL_WORK_LIMIT_FOR_TEST.with(|limit| limit.set(usize::MAX));
        assert_eq!(
            rows.len(),
            baseline.len(),
            "a reserved prefix is not charged again for its stop frontier"
        );
        assert!(
            rows.iter()
                .all(|row| row.proof == ValueTransferProof::OpenPrefix
                    && !row.complete
                    && row
                        .open
                        .iter()
                        .any(|open| open.kind == GuardedPathOpenKind::BudgetExceeded)),
            "{rows:?}"
        );
    }

    #[test]
    #[hardwon("40fedac3f3d2: callee procedure gaps were located at the caller's actual")]
    fn interproc_callee_procedure_gaps_keep_the_callee_file() {
        // A resident refusal drops the callee's rows for the selected formal,
        // so its procedure-level gaps stand in for them. They are located
        // where they are, in the callee's file, never at the caller's actual.
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname = \"downstream_test\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            )
            .file(
                "src/lib.rs",
                "mod callee;\npub fn caller(v: i32) { callee::consume(v, true); }",
            )
            .file(
                "src/callee.rs",
                "pub fn consume(formal: i32, flag: bool) -> i32 { if flag { let mut local = 1; local += 1; } formal }",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let query = crate::structural::CodeQuery::from_sexp(
            r#"(value-transfers :direction downstream :port input :depth 1 (procedure-of (function :name "caller")))"#,
        )
        .unwrap();
        super::super::value_transfers_downstream_interproc::REFUSE_CALLEE_ROWS
            .with(|refuse| refuse.set(true));
        let response = execute_workspace_request(
            &workspace,
            &brokk_bifrost_flow::FlowWorkspaceState::default(),
            &query,
        );
        super::super::value_transfers_downstream_interproc::REFUSE_CALLEE_ROWS
            .with(|refuse| refuse.set(false));
        let result = response.result().unwrap();
        let rows: Vec<_> = result
            .results
            .iter()
            .filter_map(|item| match &item.value {
                CodeQueryResultValue::ValueTransfer { value } => Some(&**value),
                _ => None,
            })
            .collect();
        let prefix = rows
            .iter()
            .find(|row| {
                row.call_frames.is_empty()
                    && row
                        .open
                        .iter()
                        .any(|open| open.kind == GuardedPathOpenKind::SemanticGap)
            })
            .unwrap_or_else(|| {
                panic!("the callee's stand-in row is the caller prefix: {result:?}")
            });
        let gaps: Vec<_> = prefix
            .open
            .iter()
            .filter(|open| open.kind == GuardedPathOpenKind::SemanticGap)
            .collect();
        assert!(!gaps.is_empty(), "{prefix:?}");
        assert!(
            gaps.iter()
                .all(|gap| gap.file.as_deref() == Some("src/callee.rs")),
            "a callee procedure gap keeps its own file: {gaps:?}"
        );
        assert!(
            gaps.iter().any(|gap| gap.range.is_some()),
            "the callee gap keeps its range: {gaps:?}"
        );
        // The caller's own stop is at the caller's actual; only the callee's
        // procedure gaps name the callee file.
        assert_eq!(
            prefix.sink.site.as_ref().map(|site| site.file.as_str()),
            Some("src/lib.rs"),
            "{prefix:?}"
        );
    }

    #[test]
    fn interproc_callee_loops_are_not_attributed_across_the_call() {
        let source = "fn callee(x: i32) { let mut y = x; while y > 0 { y -= 1; } } fn caller(v: i32) { callee(v); }";
        let (rows, _) = query(
            source,
            r#"(value-transfers :direction downstream :port input :depth 1 (procedure-of (function :name "caller")))"#,
        );
        let composed: Vec<_> = rows
            .iter()
            .filter(|row| !row.call_frames.is_empty())
            .collect();
        assert!(!composed.is_empty(), "{rows:?}");
        // The callee's loop summary is another invocation's: the composed row
        // keeps only its own procedure's loops and opens the crossing instead.
        assert!(composed.iter().all(|row| row.loops.is_empty()), "{rows:?}");
        assert!(
            composed.iter().any(|row| !row.complete
                && row.open.iter().any(|open| open.kind
                    == GuardedPathOpenKind::SemanticGap
                    && open.detail
                        == "route_fold_across_calls: loop summaries of callee are not attributed across calls")),
            "{rows:?}"
        );
    }

    #[test]
    fn interproc_transfer_cap_keeps_only_the_crossings_before_the_cut() {
        let lets = |from: &str, count: usize| {
            let mut body = String::new();
            let mut previous = from.to_owned();
            for i in 0..count {
                body.push_str(&format!("let v{i} = {previous}; "));
                previous = format!("v{i}");
            }
            (body, previous)
        };
        let (a_body, a_last) = lets("x", 30);
        let (b_body, b_last) = lets("y", 30);
        let (c_body, c_last) = lets("z", 30);
        let source = format!(
            "fn c(z: i32) -> i32 {{ {c_body} {c_last} }} \
             fn b(y: i32) -> i32 {{ {b_body} c({b_last}) }} \
             fn a(x: i32) -> i32 {{ {a_body} b({a_last}) }}"
        );
        let (rows, _) = query(
            &source,
            r#"(value-transfers :direction downstream :port input :depth 2 (procedure-of (function :name "a")))"#,
        );
        assert!(rows.iter().any(|row| row.transfers_truncated), "{rows:?}");
        for row in &rows {
            let crossed = row
                .transfers
                .iter()
                .filter(|step| step.tag == brokk_bifrost_rql_api::structural::results::ValueTransferTag::ActualFormal)
                .count();
            assert_eq!(row.call_frames.len(), crossed, "{row:?}");
        }
    }
}
