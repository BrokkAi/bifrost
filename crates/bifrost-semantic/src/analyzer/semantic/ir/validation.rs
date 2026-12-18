use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use crate::analyzer::semantic::capabilities::CapabilitySupport;

use crate::analyzer::semantic::capabilities::SemanticCapabilities;

use crate::analyzer::semantic::capabilities::SemanticCapability;

use crate::analyzer::semantic::ids::AllocationId;

use crate::analyzer::semantic::ids::BlockId;

use crate::analyzer::semantic::ids::CallSiteId;

use crate::analyzer::semantic::ids::CaptureId;

use crate::analyzer::semantic::ids::DeclarationSegmentKind;

use crate::analyzer::semantic::ids::EvidenceId;

use crate::analyzer::semantic::ids::MemoryLocationId;

use crate::analyzer::semantic::ids::ProcedureId;

use crate::analyzer::semantic::ids::ProgramPointId;

use crate::analyzer::semantic::ids::SemanticArtifactKey;

use crate::analyzer::semantic::ids::SemanticGapId;

use crate::analyzer::semantic::ids::SemanticLocator;

use crate::analyzer::semantic::ids::SemanticRole;

use crate::analyzer::semantic::ids::SourceMappingId;

use crate::analyzer::semantic::ids::SwitchFactId;

use crate::analyzer::semantic::ids::ValueId;

use crate::analyzer::semantic::provider::SemanticWork;

use crate::analyzer::semantic::ir::model::*;

#[derive(Debug, Clone, Copy)]
pub(in crate::analyzer::semantic::ir) struct Boundaries {
    pub(in crate::analyzer::semantic::ir) entry: ProgramPointId,
    pub(in crate::analyzer::semantic::ir) normal_exit: ProgramPointId,
    pub(in crate::analyzer::semantic::ir) exceptional_exit: ProgramPointId,
}

// Required construction scratch, dropped before publishing the immutable artifact.
struct IndexedProcedure<'a> {
    parts: &'a ProcedureSemanticsParts,
    loaded_locations: HashSet<(ProgramPointId, MemoryLocationId)>,
    load_points: HashSet<ProgramPointId>,
    loaded_values: HashSet<ValueId>,
    pattern_gaps: HashSet<(ProgramPointId, ValueId)>,
    unknown_field_moves: HashSet<(ProgramPointId, ValueId, ValueId)>,
    evidence_sources: HashSet<(EvidenceId, SourceMappingId)>,
    #[cfg(any(test, feature = "test-support"))]
    construction_steps: [usize; 4],
}

impl std::ops::Deref for IndexedProcedure<'_> {
    type Target = ProcedureSemanticsParts;
    fn deref(&self) -> &Self::Target {
        self.parts
    }
}

impl<'a> IndexedProcedure<'a> {
    fn new(
        parts: &'a ProcedureSemanticsParts,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<Self, SemanticIrError> {
        let mut index = Self {
            parts,
            loaded_locations: HashSet::default(),
            load_points: HashSet::default(),
            loaded_values: HashSet::default(),
            pattern_gaps: HashSet::default(),
            unknown_field_moves: HashSet::default(),
            evidence_sources: HashSet::default(),
            #[cfg(any(test, feature = "test-support"))]
            construction_steps: [0; 4],
        };
        for point in &parts.points {
            for event in &point.events {
                if cancellation.is_cancelled() {
                    return Err(SemanticIrError::procedure(
                        parts.id,
                        SemanticIrErrorKind::Cancelled,
                        "semantic validation cancelled",
                    ));
                }
                #[cfg(any(test, feature = "test-support"))]
                {
                    index.construction_steps[0] += 1;
                }
                if let SemanticEffect::MemoryLoad {
                    location, result, ..
                } = event.effect
                {
                    index.loaded_locations.insert((point.id, location));
                    index.load_points.insert(point.id);
                    index.loaded_values.insert(result);
                }
            }
        }
        for gap in &parts.gaps {
            if cancellation.is_cancelled() {
                return Err(SemanticIrError::procedure(
                    parts.id,
                    SemanticIrErrorKind::Cancelled,
                    "semantic validation cancelled",
                ));
            }
            #[cfg(any(test, feature = "test-support"))]
            {
                index.construction_steps[1] += 1;
            }
            if let SemanticGapSubject::Value(value) = gap.subject
                && gap.capability == SemanticCapability::Values
                && gap.impacts.contains(SemanticGapImpact::ValueFlow)
            {
                index.pattern_gaps.insert((gap.point, value));
            }
        }
        for fact in &parts.move_outs {
            if cancellation.is_cancelled() {
                return Err(SemanticIrError::procedure(
                    parts.id,
                    SemanticIrErrorKind::Cancelled,
                    "semantic validation cancelled",
                ));
            }
            #[cfg(any(test, feature = "test-support"))]
            {
                index.construction_steps[2] += 1;
            }
            if fact.state_after == MoveOutState::Unknown
                && matches!(fact.place, SemanticPlace::MemoryLocation(location) if parts.memory_locations.get(location.index()).is_some_and(|row| matches!(row.kind, MemoryLocationKind::Field { .. })))
            {
                index.unknown_field_moves.insert((
                    fact.point,
                    fact.source_value,
                    fact.target_value,
                ));
            }
        }
        for (row, evidence) in parts.evidence_rows.iter().enumerate() {
            let evidence_id = checked_evidence_id(parts.id, row)?;
            for source in &evidence.sources {
                if cancellation.is_cancelled() {
                    return Err(SemanticIrError::procedure(
                        parts.id,
                        SemanticIrErrorKind::Cancelled,
                        "semantic validation cancelled",
                    ));
                }
                #[cfg(any(test, feature = "test-support"))]
                {
                    index.construction_steps[3] += 1;
                }
                index.evidence_sources.insert((evidence_id, *source));
            }
        }
        Ok(index)
    }

    fn runtime_read(&self, gap: &SemanticGap) -> bool {
        match (gap.capability, gap.subject) {
            (
                SemanticCapability::FieldMemory | SemanticCapability::IndexMemory,
                SemanticGapSubject::MemoryLocation(location),
            ) => self.loaded_locations.contains(&(gap.point, location)),
            (SemanticCapability::ExceptionalControlFlow, SemanticGapSubject::Point) => {
                self.load_points.contains(&gap.point)
            }
            (SemanticCapability::Calls, SemanticGapSubject::Value(value)) => {
                self.loaded_values.contains(&value)
            }
            _ => false,
        }
    }
}

fn checked_evidence_id(procedure: ProcedureId, row: usize) -> Result<EvidenceId, SemanticIrError> {
    EvidenceId::try_from_index(row).map_err(|error| {
        SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::ResourceLimit,
            error.to_string(),
        )
    })
}

#[cfg(all(test, target_pointer_width = "64"))]
#[test]
fn evidence_index_overflow_is_a_typed_stop() {
    use crate::analyzer::semantic::ir::artifact::SemanticArtifactBuildError;
    let procedure = ProcedureId::new(0);
    assert_eq!(
        checked_evidence_id(procedure, u32::MAX as usize)
            .unwrap()
            .get(),
        u32::MAX
    );
    let error = checked_evidence_id(procedure, u32::MAX as usize + 1).unwrap_err();
    assert!(matches!(
        SemanticArtifactBuildError::from(error),
        SemanticArtifactBuildError::IndexOverflow(_)
    ));
}

#[derive(Default)]
struct ControlEdgeIndex {
    #[cfg(any(test, feature = "test-support"))]
    validation_steps: usize,
    exact: HashSet<(
        ProgramPointId,
        ProgramPointId,
        ControlEdgeKind,
        SourceMappingId,
        EvidenceId,
    )>,
    topology: HashSet<(ProgramPointId, ProgramPointId, ControlEdgeKind)>,
    outgoing_by_kind: HashMap<(ProgramPointId, ControlEdgeKind), usize>,
    outgoing_total: HashMap<ProgramPointId, usize>,
}

impl ControlEdgeIndex {
    fn insert(&mut self, edge: &ControlEdge) -> bool {
        if !self.exact.insert((
            edge.source_point,
            edge.target_point,
            edge.kind,
            edge.source,
            edge.evidence,
        )) {
            return false;
        }
        let topology_inserted =
            self.topology
                .insert((edge.source_point, edge.target_point, edge.kind));
        if topology_inserted {
            *self
                .outgoing_by_kind
                .entry((edge.source_point, edge.kind))
                .or_default() += 1;
            *self.outgoing_total.entry(edge.source_point).or_default() += 1;
        }
        true
    }

    fn contains(
        &self,
        source: ProgramPointId,
        target: ProgramPointId,
        kind: ControlEdgeKind,
    ) -> bool {
        self.topology.contains(&(source, target, kind))
    }

    fn outgoing_count(&self, source: ProgramPointId, kind: ControlEdgeKind) -> usize {
        self.outgoing_by_kind
            .get(&(source, kind))
            .copied()
            .unwrap_or_default()
    }

    fn total_outgoing_count(&self, source: ProgramPointId) -> usize {
        self.outgoing_total
            .get(&source)
            .copied()
            .unwrap_or_default()
    }
}

type CaptureDestinationIndex = HashSet<(ProcedureId, MemoryLocationId)>;
type ProcedureLocatorIndex = HashMap<SemanticLocator, ProcedureId>;
type AsyncSuspendIndex = HashMap<ProgramPointId, (ControlContinuation, ControlContinuation)>;

#[derive(Default)]
struct GapIndex {
    facts: HashMap<(ProgramPointId, SemanticGapSubject, SemanticCapability), GapFact>,
}

struct GapFact {
    id: SemanticGapId,
    kind: SemanticGapKind,
    detail: Box<str>,
}

impl GapIndex {
    fn insert(
        &mut self,
        procedure: &ProcedureSemanticsParts,
        gap: &SemanticGap,
    ) -> Result<(), SemanticIrError> {
        let fact = (gap.point, gap.subject, gap.capability);
        if let Some(previous) = self.facts.insert(
            fact,
            GapFact {
                id: gap.id,
                kind: gap.kind,
                detail: gap.detail.as_ref().into(),
            },
        ) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} ({}) duplicates gap {} ({}) at the same scoped fact with {} and {} outcomes",
                    gap.id,
                    gap.detail,
                    previous.id,
                    previous.detail,
                    previous.kind.label(),
                    gap.kind.label()
                ),
            ));
        }
        Ok(())
    }

    fn fact_kind(
        &self,
        point: ProgramPointId,
        subject: SemanticGapSubject,
        capability: SemanticCapability,
    ) -> Option<SemanticGapKind> {
        self.facts
            .get(&(point, subject, capability))
            .map(|fact| fact.kind)
    }
}

pub(super) fn measure_artifact_work(
    key: &SemanticArtifactKey,
    procedures: &[ProcedureSemanticsParts],
    go_predeclared_builtin_assumptions: &[GoPredeclaredBuiltin],
) -> (SemanticWork, SemanticWork) {
    let mut work = SemanticWork {
        procedures: procedures.len(),
        owned_text_bytes: key
            .path()
            .as_str()
            .len()
            .saturating_add(key.adapter().name().len()),
        ..SemanticWork::default()
    };
    work.nested_entries = work
        .nested_entries
        .saturating_add(go_predeclared_builtin_assumptions.len());
    for procedure in procedures {
        work.nested_entries = work
            .nested_entries
            .saturating_add(procedure.go_predeclared_builtin_assumptions.len());
    }

    let mut guarded = SemanticWork::default();
    for procedure in procedures {
        let mut census = measure_base_procedure_work(procedure);
        census.procedures = 0;
        work = work.conservative_add(census);
        guarded = guarded.conservative_add(measure_guarded_procedure_work(procedure));
    }

    (work, work.conservative_add(guarded))
}

/// Procedure-local validation and freeze scratch, derived from the same row
/// census as artifact admission. Each table is bounded by the rows that can
/// insert into it; old and new hash backings can overlap during growth.
pub(super) fn validation_scratch_bytes(work: SemanticWork) -> u64 {
    use crate::analyzer::semantic::construction_memory::{
        capacity_bytes, hash_capacity_bytes, hash_growth_bytes,
    };
    use std::mem::size_of;

    fn table<T>(count: usize) -> u64 {
        if count == 0 {
            return 0;
        }
        hash_growth_bytes(size_of::<T>(), 0, 0, count)
            .saturating_add(hash_capacity_bytes(size_of::<T>(), count))
    }
    let mut bytes = 0_u64;
    macro_rules! add_table {
        ($entry:ty, $count:expr) => {
            bytes = bytes.saturating_add(table::<$entry>($count));
        };
    }
    // IndexedProcedure's loads, gaps, moves and evidence sources.
    add_table!((ProgramPointId, MemoryLocationId), work.events);
    add_table!(ProgramPointId, work.events);
    add_table!(ValueId, work.events);
    add_table!((ProgramPointId, ValueId), work.gaps);
    add_table!((ProgramPointId, ValueId, ValueId), work.nested_entries);
    add_table!((EvidenceId, SourceMappingId), work.nested_entries);
    // ControlEdgeIndex, the gap index, and the candidate-gap set.
    add_table!(
        (
            ProgramPointId,
            ProgramPointId,
            ControlEdgeKind,
            SourceMappingId,
            EvidenceId
        ),
        work.control_edges
    );
    add_table!(
        (ProgramPointId, ProgramPointId, ControlEdgeKind),
        work.control_edges
    );
    add_table!(
        ((ProgramPointId, ControlEdgeKind), usize),
        work.control_edges
    );
    add_table!((ProgramPointId, usize), work.control_edges);
    add_table!(
        (
            (ProgramPointId, SemanticGapSubject, SemanticCapability),
            GapFact
        ),
        work.gaps
    );
    add_table!((SemanticGapSubject, SemanticCapability), work.gaps);
    add_table!(
        (
            ProgramPointId,
            SemanticCapability,
            EvidenceId,
            SourceMappingId,
            &str
        ),
        work.gaps
    );
    // Value parameters, duplicate-value ordinals and capture consistency.
    add_table!((u32, FormalMultiplicity), work.values);
    add_table!(u32, work.values);
    add_table!(((&SemanticLocator, &str), usize), work.values);
    add_table!(((&SemanticLocator, &str), usize), work.values);
    add_table!(
        (
            ProgramPointId,
            ValueId,
            ValueId,
            ProcedureId,
            MemoryLocationId
        ),
        work.captures
    );
    add_table!(
        ((ProcedureId, MemoryLocationId), CaptureMode),
        work.captures
    );
    // Local validation sets, including the largest candidate list in one row.
    add_table!(SemanticGapId, work.nested_entries);
    add_table!(&CallableTarget, work.nested_entries);
    add_table!(ValueId, work.nested_entries);
    add_table!(
        (ProgramPointId, ValueId, AllocationId, ProcedureId),
        work.events
    );
    add_table!(
        (ProgramPointId, (ControlContinuation, ControlContinuation)),
        work.events
    );
    add_table!(
        ((ProgramPointId, AsyncResumeKind), Vec<ProgramPointId>),
        work.events
    );
    // Freeze builds call-phase maps from callees, returns and thrown values.
    let phases = if work.call_sites == 0 {
        0
    } else {
        work.call_sites
            .saturating_mul(2)
            .saturating_add(work.nested_entries)
    };
    add_table!((ValueId, Vec<ProgramPointId>), phases);
    add_table!((ValueId, ProgramPointId), phases);
    add_table!(((ValueId, ProgramPointId), Vec<CallSiteId>), phases);

    // Dense membership and event counters, plus nested vector payloads.
    let dense_rows = work
        .program_points
        .saturating_add(work.allocations)
        .saturating_add(work.captures)
        .saturating_add(work.call_sites.saturating_mul(3))
        .saturating_add(work.gaps)
        .saturating_add(work.control_edges)
        .saturating_add(work.events)
        .saturating_add(work.nested_entries)
        .saturating_add(work.procedures);
    bytes
        .saturating_add(capacity_bytes(
            size_of::<[usize; 2]>(),
            dense_rows.saturating_mul(4),
        ))
        // Gap and capture validation clone owned detail strings.
        .saturating_add((work.owned_text_bytes as u64).saturating_mul(4))
        .saturating_add(
            (work.gaps.saturating_add(work.captures) as u64)
                .saturating_mul(crate::analyzer::semantic::retained_weight::heap(1)),
        )
        // Per-key vectors in the resume and call indexes have separate backing.
        .saturating_add(
            (work.events.saturating_add(phases) as u64)
                .saturating_mul(crate::analyzer::semantic::retained_weight::heap(1)),
        )
}

/// The locator and capture indexes live across every individual procedure's
/// validation. Procedure-local scratch is sized separately at its maximum.
pub(super) fn artifact_validation_scratch_bytes(work: SemanticWork) -> u64 {
    use crate::analyzer::semantic::construction_memory::{capacity_bytes, hash_growth_bytes};
    use std::mem::size_of;
    hash_growth_bytes(
        size_of::<(SemanticLocator, ProcedureId)>(),
        0,
        0,
        work.procedures,
    )
    .saturating_mul(2)
    .saturating_add(
        hash_growth_bytes(
            size_of::<(ProcedureId, MemoryLocationId)>(),
            0,
            0,
            work.captures,
        )
        .saturating_mul(2),
    )
    .saturating_add(
        hash_growth_bytes(
            size_of::<(ProcedureId, Vec<ProcedureId>)>(),
            0,
            0,
            work.procedures,
        )
        .saturating_mul(2),
    )
    .saturating_add(capacity_bytes(
        size_of::<ProcedureValidation<'_>>() + size_of::<usize>() + size_of::<u8>(),
        work.procedures.saturating_mul(4),
    ))
    .saturating_add(capacity_bytes(
        size_of::<ProcedureId>(),
        work.procedures.saturating_mul(4),
    ))
    .saturating_add(
        (work.procedures as u64)
            .saturating_mul(crate::analyzer::semantic::retained_weight::heap(1)),
    )
}

// This reservation exists only on the failure-only contained path. Healthy
// construction and stored hydration retain the original reservation formula.
pub(super) fn containment_scratch_bytes(work: SemanticWork) -> u64 {
    use crate::analyzer::semantic::construction_memory::{capacity_bytes, hash_growth_bytes};
    use std::mem::size_of;
    0_u64
        .saturating_add(capacity_bytes(size_of::<(u32, u32)>(), work.call_sites))
        .saturating_add(capacity_bytes(
            size_of::<crate::analyzer::semantic::SourceSpan>(),
            work.nested_entries,
        ))
        .saturating_add(capacity_bytes(
            size_of::<CaptureInterfaceFact>(),
            work.captures
                .saturating_add(work.memory_locations)
                .saturating_mul(2),
        ))
        .saturating_add(capacity_bytes(
            size_of::<super::artifact::ProcedureHeader>()
                + size_of::<SemanticWork>() * 2
                + size_of::<Vec<ProcedureId>>(),
            work.procedures.saturating_mul(4),
        ))
        .saturating_add(hash_growth_bytes(
            size_of::<SemanticGapSubject>(),
            0,
            0,
            work.gaps,
        ))
}

fn account_target_resolution(resolution: &CallableTargetResolution, work: &mut SemanticWork) {
    work.nested_entries = work
        .nested_entries
        .saturating_add(resolution.candidates().len());
    for target in resolution.candidates() {
        match target {
            CallableTarget::Artifact(target) => {
                let identity = target.identity();
                account_text(&identity.id, work);
                account_text(&identity.artifact_sha256, work);
                account_text(&identity.package_identity, work);
                account_text(&identity.anchor.file, work);
                for owner in &identity.lexical_owner_chain {
                    account_text(&owner.file, work);
                }
                account_text(&identity.signature.function_type.file, work);
                for parameter in identity
                    .signature
                    .parameters
                    .iter()
                    .chain(&identity.signature.results)
                {
                    account_text(&parameter.type_node.file, work);
                }
                for declaration in &identity.signature.declaration_chain {
                    account_text(&declaration.file, work);
                }
                work.nested_entries = work.nested_entries.saturating_add(
                    identity.lexical_owner_chain.len()
                        + identity.signature.parameters.len()
                        + identity.signature.results.len()
                        + identity.signature.declaration_chain.len(),
                );
            }
            CallableTarget::Local(_) => {}
            CallableTarget::Unmaterialized(locator) | CallableTarget::External(locator) => {
                account_locator(locator, work);
            }
        }
    }
}

fn account_locator(locator: &SemanticLocator, work: &mut SemanticWork) {
    account_text(locator.path().as_str(), work);
    work.nested_entries = work
        .nested_entries
        .saturating_add(locator.declaration().segments().len());
    for segment in locator.declaration().segments() {
        if let Some(name) = segment.name() {
            account_text(name, work);
        }
    }
}

fn account_place(place: &SemanticPlace, work: &mut SemanticWork) {
    if let SemanticPlace::LocalBinding(locator) = place {
        account_locator(locator, work);
    }
}

fn account_text(text: &str, work: &mut SemanticWork) {
    work.owned_text_bytes = work.owned_text_bytes.saturating_add(text.len());
}

#[derive(Debug)]
pub(super) enum CaptureInterfaceFact {
    Slot {
        owner: ProcedureId,
        parent: ProcedureId,
        location: MemoryLocationId,
        has_binding: bool,
        has_gap: bool,
        source: Option<SemanticLocator>,
    },
    Destination {
        owner: ProcedureId,
        target: ProcedureId,
        capture: CaptureId,
        destination: MemoryLocationId,
        destination_parent: Option<ProcedureId>,
    },
}

pub(super) struct ArtifactValidation {
    pub errors: Vec<Option<SemanticIrError>>,
    pub interfaces: Vec<CaptureInterfaceFact>,
}

impl CaptureInterfaceFact {
    pub(super) fn edge(&self) -> (ProcedureId, ProcedureId) {
        match self {
            Self::Slot { owner, parent, .. } => (*parent, *owner),
            Self::Destination { owner, target, .. } => (*target, *owner),
        }
    }

    pub(super) fn validate(
        &self,
        failed: impl Fn(ProcedureId) -> bool,
    ) -> Result<(), SemanticIrError> {
        let (neighbor, dependent) = self.edge();
        if failed(neighbor) || failed(dependent) {
            return Ok(());
        }
        match self {
            Self::Slot {
                owner,
                location,
                has_binding,
                has_gap,
                source,
                ..
            } if !has_binding && !has_gap => {
                let error = SemanticIrError::procedure(
                    *owner,
                    SemanticIrErrorKind::CaptureContract,
                    format!(
                        "capture location {} has no lexical-parent binding or explicit capture gap",
                        location
                    ),
                );
                Err(match source {
                    Some(locator) => error.at_source(locator),
                    None => error,
                })
            }
            Self::Destination {
                owner,
                target,
                capture,
                destination,
                destination_parent,
            } if *destination_parent != Some(*owner) => Err(SemanticIrError::procedure(
                *owner,
                SemanticIrErrorKind::CaptureContract,
                format!(
                    "capture {} destination {} in procedure {} is not a capture slot for lexical parent {}",
                    capture, destination, target, owner
                ),
            )),
            _ => Ok(()),
        }
    }
}

fn visit_capture_interfaces(
    context: &[ProcedureValidation<'_>],
    captures: &CaptureDestinationIndex,
    procedure: &ProcedureSemanticsParts,
    mut visit: impl FnMut(CaptureInterfaceFact) -> Result<(), SemanticIrError>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticIrError> {
    let check_cancel = |index: usize| {
        if index.is_multiple_of(256) && cancellation.is_cancelled() {
            Err(SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ))
        } else {
            Ok(())
        }
    };
    let mut gap_subjects = None;
    for (index, location) in procedure.memory_locations.iter().enumerate() {
        check_cancel(index)?;
        if let MemoryLocationKind::Capture { lexical_parent, .. } = &location.kind {
            let has_binding = captures.contains(&(procedure.id, location.id));
            let has_gap = if has_binding {
                false
            } else {
                if gap_subjects.is_none() {
                    let mut subjects = HashSet::default();
                    for (index, gap) in procedure.gaps.iter().enumerate() {
                        check_cancel(index)?;
                        if gap.capability == SemanticCapability::Captures {
                            subjects.insert(gap.subject);
                        }
                    }
                    gap_subjects = Some(subjects);
                }
                gap_subjects
                    .as_ref()
                    .expect("capture gap index was initialized")
                    .contains(&SemanticGapSubject::MemoryLocation(location.id))
            };
            visit(CaptureInterfaceFact::Slot {
                owner: procedure.id,
                parent: *lexical_parent,
                location: location.id,
                has_binding,
                has_gap,
                source: procedure
                    .source_mappings
                    .get(location.source.index())
                    .map(|mapping| mapping.locator.clone()),
            })?;
        }
    }
    for (index, capture) in procedure.captures.iter().enumerate() {
        check_cancel(index)?;
        let kind =
            &context[capture.target.index()].memory_locations[capture.destination.index()].kind;
        let destination_parent = match kind {
            MemoryLocationKind::Capture { lexical_parent, .. } => Some(*lexical_parent),
            _ => None,
        };
        visit(CaptureInterfaceFact::Destination {
            owner: procedure.id,
            target: capture.target,
            capture: capture.id,
            destination: capture.destination,
            destination_parent,
        })?;
    }
    Ok(())
}

pub(in crate::analyzer::semantic::ir) fn validate_artifact(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &[ProcedureSemanticsParts],
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<ArtifactValidation, SemanticIrError> {
    validate_artifact_rows(key, capabilities, procedures, cancellation)
        .map_err(|error| error.at_procedure_source(procedures))
}

fn validate_artifact_rows(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &[ProcedureSemanticsParts],
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<ArtifactValidation, SemanticIrError> {
    let (locators, capture_destinations, context) =
        prepare_artifact_validation(key, capabilities, procedures, cancellation)?;
    let mut errors = Vec::with_capacity(procedures.len());
    for procedure in procedures {
        if cancellation.is_cancelled() {
            return Err(SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ));
        }
        let result = validate_local_part(
            key,
            capabilities,
            &context,
            &locators,
            procedure,
            cancellation,
        );
        match result {
            Ok(()) => errors.push(None),
            Err(error)
                if matches!(
                    error.kind(),
                    SemanticIrErrorKind::Cancelled | SemanticIrErrorKind::ResourceLimit
                ) =>
            {
                return Err(error);
            }
            Err(error) => errors.push(Some(error.at_procedure_source(procedures))),
        }
    }
    let mut interfaces = Vec::new();
    for procedure in procedures {
        visit_capture_interfaces(
            &context,
            &capture_destinations,
            procedure,
            |fact| {
                interfaces.push(fact);
                Ok(())
            },
            cancellation,
        )?;
        if let Some((alternate, _)) = procedure.candidate_macro_alternate_parts() {
            visit_capture_interfaces(
                &context,
                &capture_destinations,
                alternate,
                |fact| {
                    interfaces.push(fact);
                    Ok(())
                },
                cancellation,
            )?;
        }
    }
    Ok(ArtifactValidation { errors, interfaces })
}

// Shared artifact-wide preflight: all raw references are checked before local indexes.
fn prepare_artifact_validation<'a>(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &'a [ProcedureSemanticsParts],
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<
    (
        ProcedureLocatorIndex,
        CaptureDestinationIndex,
        Vec<ProcedureValidation<'a>>,
    ),
    SemanticIrError,
> {
    let locators = validate_artifact_headers(key, capabilities, procedures, cancellation)?;
    let capture_destinations = procedures
        .iter()
        .flat_map(|procedure| {
            procedure
                .captures
                .iter()
                .map(|capture| (capture.target, capture.destination))
        })
        .collect();
    let context = procedures
        .iter()
        .map(|procedure| ProcedureValidation {
            id: procedure.id,
            locator: &procedure.locator,
            lexical_parent: procedure.lexical_parent,
            memory_locations: &procedure.memory_locations,
        })
        .collect::<Vec<_>>();
    for procedure in procedures {
        validate_foreign_preflight(key, &context, &locators, procedure, cancellation)?;
        if let Some((alternate, _)) = procedure.candidate_macro_alternate_parts() {
            if alternate.id != procedure.id {
                return Err(SemanticIrError::procedure(
                    procedure.id,
                    SemanticIrErrorKind::DenseId,
                    "candidate alternate procedure id differs from its owner",
                ));
            }
            validate_foreign_preflight(key, &context, &locators, alternate, cancellation)?;
        }
    }
    Ok((locators, capture_destinations, context))
}

fn validate_local_part(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    context: &[ProcedureValidation<'_>],
    locators: &ProcedureLocatorIndex,
    procedure: &ProcedureSemanticsParts,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticIrError> {
    validate_procedure(
        key,
        capabilities,
        context,
        locators,
        procedure,
        cancellation,
    )?;
    if let Some((alternate, _)) = procedure.candidate_macro_alternate_parts() {
        validate_procedure(
            key,
            capabilities,
            context,
            locators,
            alternate,
            cancellation,
        )?;
    }
    Ok(())
}

/// Validate a fully available artifact without allocating failure snapshots.
pub(super) fn validate_artifact_fully(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &[ProcedureSemanticsParts],
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticIrError> {
    (|| {
        let (locators, captures, context) =
            prepare_artifact_validation(key, capabilities, procedures, cancellation)?;
        for procedure in procedures {
            if cancellation.is_cancelled() {
                return Err(SemanticIrError::artifact(
                    SemanticIrErrorKind::Cancelled,
                    "semantic validation cancelled",
                ));
            }
            validate_local_part(
                key,
                capabilities,
                &context,
                &locators,
                procedure,
                cancellation,
            )?;
        }
        for procedure in procedures {
            visit_capture_interfaces(
                &context,
                &captures,
                procedure,
                |fact| fact.validate(|_| false),
                cancellation,
            )?;
            if let Some((alternate, _)) = procedure.candidate_macro_alternate_parts() {
                visit_capture_interfaces(
                    &context,
                    &captures,
                    alternate,
                    |fact| fact.validate(|_| false),
                    cancellation,
                )?;
            }
        }
        Ok(())
    })()
    .map_err(|error: SemanticIrError| error.at_procedure_source(procedures))
}

// The header pass establishes dense IDs and the parent forest before any body
// or cross-procedure table is indexed. Additional foreign-reference preflight
// belongs here when validation is split into contained procedure stages.
// Inspect raw foreign references before any local indexes are built. Base target
// tables also govern candidate alternates, as in ordinary validation.
fn validate_foreign_preflight(
    key: &SemanticArtifactKey,
    procedures: &[ProcedureValidation<'_>],
    locators: &ProcedureLocatorIndex,
    parts: &ProcedureSemanticsParts,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticIrError> {
    let id = parts.id;
    macro_rules! check_cancel {
        ($index:expr) => {
            if $index.is_multiple_of(256) && cancellation.is_cancelled() {
                return Err(SemanticIrError::artifact(
                    SemanticIrErrorKind::Cancelled,
                    "semantic validation cancelled",
                ));
            }
        };
    }
    check_cancel!(0_usize);
    let check_place = |place: &SemanticPlace, context: &str| {
        if let SemanticPlace::LocalBinding(locator) = place {
            validate_locator_scope(key, id, context, locator)?;
        }
        Ok(())
    };
    let check_targets = |targets: &CallableTargetResolution, context: &str| {
        for (index, target) in targets.candidates().iter().enumerate() {
            check_cancel!(index);
            validate_foreign_target(id, procedures, locators, target, context)?;
        }
        Ok(())
    };
    ensure_source(id, parts.source, parts.source_mappings.len(), "procedure")?;
    let mapping = &parts.source_mappings[parts.source.index()];
    if mapping.id != parts.source {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::DenseId,
            format!(
                "source_mappings row {} carries id {}; expected {}",
                parts.source.index(),
                mapping.id,
                parts.source.index()
            ),
        ));
    }
    for (index, mapping) in parts.source_mappings.iter().enumerate() {
        check_cancel!(index);
        validate_locator_scope(key, id, "source mapping", &mapping.locator)?;
        if let Some(identity) = mapping.ast_identity
            && identity.content() != key.revision().content()
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::SourceScope,
                format!(
                    "source mapping {} structural identity belongs to content {}, expected artifact revision content {}",
                    mapping.id,
                    identity.content(),
                    key.revision().content()
                ),
            ));
        }
    }
    for (index, location) in parts.memory_locations.iter().enumerate() {
        check_cancel!(index);
        if let MemoryLocationKind::Capture { lexical_parent, .. } = &location.kind {
            ensure_index(
                id,
                "capture-slot lexical parent",
                lexical_parent.index(),
                procedures.len(),
            )?;
            if parts.lexical_parent != Some(*lexical_parent) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CaptureContract,
                    format!(
                        "capture location {} names procedure {} as lexical parent, but procedure {} has parent {:?}",
                        location.id, lexical_parent, id, parts.lexical_parent
                    ),
                ));
            }
        }
    }
    for (index, capture) in parts.captures.iter().enumerate() {
        check_cancel!(index);
        ensure_index(
            id,
            "capture target procedure",
            capture.target.index(),
            procedures.len(),
        )?;
        let target = &procedures[capture.target.index()];
        if target.lexical_parent != Some(id) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CaptureContract,
                format!(
                    "capture {} targets procedure {}, which is not a lexical child",
                    capture.id, capture.target
                ),
            ));
        }
        if capture.destination.index() >= target.memory_locations.len() {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CaptureContract,
                format!(
                    "capture {} destination {} is outside target procedure {} memory-location table of length {}; creator-local locations cannot be used here",
                    capture.id,
                    capture.destination,
                    capture.target,
                    target.memory_locations.len()
                ),
            ));
        }
    }
    for (index, call) in parts.call_sites.iter().enumerate() {
        check_cancel!(index);
        check_targets(&call.declared_targets, "call site declared target")?;
        if let Some(place) = call
            .member_selection
            .as_ref()
            .and_then(|selection| selection.receiver_place.as_ref())
        {
            check_place(place, "member selection receiver place")?;
        }
    }
    for (index, fact) in parts.drops.iter().enumerate() {
        check_cancel!(index);
        check_place(&fact.place, "drop place")?;
        if let DropBehavior::Destructor(targets) = &fact.behavior {
            check_targets(targets, "drop destructor target")?;
        }
    }
    for (index, fact) in parts.move_outs.iter().enumerate() {
        check_cancel!(index);
        check_place(&fact.place, "move-out place")?;
    }
    for (index, fact) in parts.scope_ends.iter().enumerate() {
        check_cancel!(index);
        check_place(&fact.place, "scope-end place")?;
    }
    for (index, origin) in parts.pointer_origins.iter().enumerate() {
        check_cancel!(index);
        if let PointerOriginKind::StackPlace { place } = &origin.kind {
            check_place(place, "stack pointer origin place")?;
        }
    }
    for (index, fact) in parts.incomplete_facts.iter().enumerate() {
        check_cancel!(index);
        if let SemanticIncompleteSubject::Place(place) = &fact.subject {
            check_place(place, "incomplete-fact place")?;
        }
    }
    for (index, node) in parts.cleanup_chains.nodes().iter().enumerate() {
        check_cancel!(index);
        use crate::analyzer::semantic::cfg::ScopeCleanupAction;
        for (index, entry) in node.actions.iter().enumerate() {
            check_cancel!(index);
            match &entry.action {
                ScopeCleanupAction::Drop {
                    place, behavior, ..
                } => {
                    check_place(place, "cleanup action place")?;
                    if let DropBehavior::Destructor(targets) = behavior {
                        check_targets(targets, "drop destructor target")?;
                    }
                }
                ScopeCleanupAction::ScopeEnd { place, .. } => {
                    check_place(place, "cleanup action place")?
                }
            }
        }
        for (index, owner) in node.owners.iter().enumerate() {
            check_cancel!(index);
            check_place(&owner.place, "cleanup owner place")?;
        }
    }
    for point in &parts.points {
        if cancellation.is_cancelled() {
            return Err(SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ));
        }
        for (index, event) in point.events.iter().enumerate() {
            check_cancel!(index);
            match &event.effect {
                SemanticEffect::AggregateInitializer { selector, .. } => {
                    validate_locator_scope(key, id, "aggregate initializer selector", selector)?
                }
                SemanticEffect::CallableCreation { callable, .. }
                | SemanticEffect::CallableReference { callable, .. } => {
                    check_targets(&callable.targets, "callable target")?;
                    if matches!(&event.effect, SemanticEffect::CallableCreation { .. }) {
                        if callable.targets.candidates().len() > 1 {
                            return Err(SemanticIrError::procedure(
                                id,
                                SemanticIrErrorKind::CallableContract,
                                "callable creation cannot identify more than one nested executable body",
                            ));
                        }
                        for target in callable.targets.candidates() {
                            match target {
                                CallableTarget::Local(target)
                                    if procedures[target.index()].lexical_parent == Some(id) => {}
                                CallableTarget::Local(target) => {
                                    return Err(SemanticIrError::procedure(
                                        id,
                                        SemanticIrErrorKind::CallableContract,
                                        format!(
                                            "callable creation targets procedure {}, which is not a lexical child",
                                            target
                                        ),
                                    ));
                                }
                                CallableTarget::Unmaterialized(locator)
                                    if is_direct_lexical_child(&parts.locator, locator) => {}
                                CallableTarget::Unmaterialized(_) => {
                                    return Err(SemanticIrError::procedure(
                                        id,
                                        SemanticIrErrorKind::CallableContract,
                                        "unmaterialized callable creation target is not a direct lexical child",
                                    ));
                                }
                                CallableTarget::External(_) | CallableTarget::Artifact(_) => {
                                    return Err(SemanticIrError::procedure(
                                        id,
                                        SemanticIrErrorKind::CallableContract,
                                        "callable creation must target a separate lexical-child procedure; existing declarations are callable references",
                                    ));
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn validate_artifact_headers(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &[ProcedureSemanticsParts],
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<HashMap<SemanticLocator, ProcedureId>, SemanticIrError> {
    if cancellation.is_cancelled() {
        return Err(SemanticIrError::artifact(
            SemanticIrErrorKind::Cancelled,
            "semantic validation cancelled",
        ));
    }
    if key.language().language() == brokk_bifrost_core::analyzer::model::Language::None {
        return Err(SemanticIrError::artifact(
            SemanticIrErrorKind::ArtifactIdentity,
            "semantic artifact language must be analyzable",
        ));
    }
    if !procedures.is_empty() {
        for capability in [
            SemanticCapability::Procedures,
            SemanticCapability::EntryBoundary,
            SemanticCapability::NormalExitBoundary,
            SemanticCapability::ExceptionalExitBoundary,
            SemanticCapability::BasicBlocks,
            SemanticCapability::ProgramPoints,
        ] {
            require_artifact_capability(capabilities, capability, "procedure core")?;
        }
    }
    let mut locators = HashMap::default();
    for (index, procedure) in procedures.iter().enumerate() {
        if procedure.id.index() != index {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::DenseId,
                format!(
                    "procedures row {index} carries id {}; expected {index}",
                    procedure.id
                ),
            ));
        }
        validate_locator_scope(key, procedure.id, "procedure locator", &procedure.locator)?;
        if procedure.locator.role() != SemanticRole::Procedure {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::LocatorRole,
                format!(
                    "procedure locator has role {}, expected {}",
                    procedure.locator.role().stable_label(),
                    SemanticRole::Procedure.stable_label()
                ),
            ));
        }
        if let Some(first) = locators.insert(procedure.locator.clone(), procedure.id) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::DuplicateLocator,
                format!("procedure locator is already owned by procedure {first}"),
            ));
        }
        if let Some(parent) = procedure.lexical_parent {
            ensure_index(
                procedure.id,
                "lexical parent",
                parent.index(),
                procedures.len(),
            )?;
            if parent == procedure.id {
                return Err(SemanticIrError::procedure(
                    procedure.id,
                    SemanticIrErrorKind::ParentCycle,
                    "procedure cannot be its own lexical parent",
                ));
            }
        }
    }

    validate_parent_forest(procedures)?;
    Ok(locators)
}

fn validate_locator_scope(
    key: &SemanticArtifactKey,
    procedure: ProcedureId,
    context: &str,
    locator: &SemanticLocator,
) -> Result<(), SemanticIrError> {
    if locator.mount() != key.mount()
        || locator.path() != key.path()
        || locator.language() != key.language()
    {
        return Err(SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::SourceScope,
            format!(
                "{context} belongs to mount/path/language outside artifact {}/{} ({})",
                key.mount(),
                key.path(),
                key.language()
            ),
        ));
    }
    Ok(())
}

/// Validate a single-parent forest without recursive stack growth.
fn validate_parent_forest(procedures: &[ProcedureSemanticsParts]) -> Result<(), SemanticIrError> {
    // 0 = unseen, 1 = on the current iterative path, 2 = complete.
    let mut state = vec![0_u8; procedures.len()];
    for start in 0..procedures.len() {
        if state[start] != 0 {
            continue;
        }
        let mut path = Vec::new();
        let mut cursor = Some(start);
        while let Some(index) = cursor {
            match state[index] {
                0 => {
                    state[index] = 1;
                    path.push(index);
                    cursor = procedures[index].lexical_parent.map(ProcedureId::index);
                }
                1 => {
                    return Err(SemanticIrError::procedure(
                        procedures[index].id,
                        SemanticIrErrorKind::ParentCycle,
                        "lexical-parent relation contains a cycle",
                    ));
                }
                2 => break,
                _ => unreachable!("parent validation state is internal"),
            }
        }
        for index in path {
            state[index] = 2;
        }
    }
    Ok(())
}

struct ProcedureValidation<'a> {
    id: ProcedureId,
    locator: &'a SemanticLocator,
    lexical_parent: Option<ProcedureId>,
    memory_locations: &'a [MemoryLocation],
}

pub(super) fn validate_ownership_projection(
    base: &super::artifact::SemanticArtifact,
    target: &ProcedureSemanticsParts,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticIrError> {
    if let Some((_, cause)) = base.unavailable_slots().next() {
        return Err(cause.failure.as_ref().clone());
    }
    let Some(original) = base.procedure(target.id) else {
        return Err(SemanticIrError::procedure(
            target.id,
            SemanticIrErrorKind::OutOfBounds,
            "ownership target is absent",
        ));
    };
    if original.locator() != &target.locator || original.lexical_parent() != target.lexical_parent {
        return Err(SemanticIrError::procedure(
            target.id,
            SemanticIrErrorKind::CallContract,
            "ownership projection changed target topology",
        ));
    }
    FrozenBaseContext::new(base).validate(target, cancellation)
}

/// The validation context of an already frozen base artifact, built once so
/// that every alternate attached to it is checked against the same tables.
pub(super) struct FrozenBaseContext<'a> {
    base: &'a super::artifact::SemanticArtifact,
    procedures: Vec<ProcedureValidation<'a>>,
    locators: ProcedureLocatorIndex,
    captures: CaptureDestinationIndex,
}

impl<'a> FrozenBaseContext<'a> {
    pub(super) fn new(base: &'a super::artifact::SemanticArtifact) -> Self {
        let procedures = base
            .procedures()
            .iter()
            .map(|procedure| ProcedureValidation {
                id: procedure.id(),
                locator: procedure.locator(),
                lexical_parent: procedure.lexical_parent(),
                memory_locations: procedure.memory_locations(),
            })
            .collect::<Vec<_>>();
        let locators = base
            .procedures()
            .iter()
            .map(|procedure| (procedure.locator().clone(), procedure.id()))
            .collect();
        let captures = base
            .procedures()
            .iter()
            .flat_map(|procedure| {
                procedure
                    .captures()
                    .iter()
                    .map(|capture| (capture.target, capture.destination))
            })
            .collect();
        Self {
            base,
            procedures,
            locators,
            captures,
        }
    }

    pub(super) fn validate(
        &self,
        target: &ProcedureSemanticsParts,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<(), SemanticIrError> {
        validate_procedure(
            self.base.key(),
            self.base.capabilities(),
            &self.procedures,
            &self.locators,
            target,
            cancellation,
        )
        .and_then(|()| {
            visit_capture_interfaces(
                &self.procedures,
                &self.captures,
                target,
                |fact| fact.validate(|_| false),
                cancellation,
            )
        })
        .map_err(|error| error.at_source(&target.locator))
    }
}

fn validate_procedure(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    procedure: &ProcedureSemanticsParts,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;

    validate_dense_rows(procedure)?;
    let procedure = &IndexedProcedure::new(procedure, cancellation)?;
    let span = procedure.locator.anchor().span();
    if procedure
        .source_range_holes
        .iter()
        .any(|hole| hole.start_byte() < span.start_byte() || span.end_byte() < hole.end_byte())
    {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::SourceScope,
            format!(
                "source ownership holes {:?} extend outside procedure span {:?}",
                procedure.source_range_holes, span
            ),
        ));
    }
    for mapping in &procedure.source_mappings {
        validate_locator_scope(key, id, "source mapping", &mapping.locator)?;
        if let Some(identity) = mapping.ast_identity
            && identity.content() != key.revision().content()
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::SourceScope,
                format!(
                    "source mapping {} structural identity belongs to content {}, expected artifact revision content {}",
                    mapping.id,
                    identity.content(),
                    key.revision().content()
                ),
            ));
        }
    }

    ensure_source(
        id,
        procedure.source,
        procedure.source_mappings.len(),
        "procedure",
    )?;
    ensure_evidence(
        id,
        procedure.evidence,
        procedure.evidence_rows.len(),
        "procedure",
    )?;

    for evidence in &procedure.evidence_rows {
        if evidence.sources.is_empty() {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::OutOfBounds,
                format!("evidence {} has no source mapping", evidence.id),
            ));
        }
        for source in &evidence.sources {
            ensure_source(
                id,
                *source,
                procedure.source_mappings.len(),
                "evidence source",
            )?;
        }
        if matches!(&evidence.proof, ProofStatus::Unproven(reason) if reason.is_empty()) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!("evidence {} has an empty unproven reason", evidence.id),
            ));
        }
        if matches!(
            &evidence.completeness,
            EvidenceCompleteness::Partial(reason) if reason.is_empty()
        ) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!("evidence {} has an empty partial reason", evidence.id),
            ));
        }
    }

    let async_suspends = index_async_suspends(procedure)?;
    let mut gap_index = GapIndex::default();
    for gap in &procedure.gaps {
        ensure_point(id, gap.point, procedure.points.len(), "gap point")?;
        validate_metadata(id, gap.source, gap.evidence, procedure, "gap")?;
        if gap.dispatch != super::model::CallTargetDispatch::Unspecified
            && !(matches!(gap.subject, SemanticGapSubject::CallSite(_))
                && gap.capability == SemanticCapability::Calls)
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} carries dispatch metadata outside a call-target gap",
                    gap.id
                ),
            ));
        }
        if gap.detail.is_empty() {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!("gap {} has no diagnostic detail", gap.id),
            ));
        }
        if gap.subject == SemanticGapSubject::FutureConstruction
            && (procedure.properties.invocation
                != super::model::ProcedureInvocationKind::DeferredBody
                || !procedure.points[gap.point.index()]
                    .events
                    .iter()
                    .any(|event| matches!(event.effect, SemanticEffect::Entry))
                || gap.capability != SemanticCapability::DeferredExecution)
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                "future construction obligation requires a deferred body's entry",
            ));
        }
        if gap.subject == SemanticGapSubject::FutureActivation
            && (!async_suspends.contains_key(&gap.point)
                || !matches!(
                    gap.capability,
                    SemanticCapability::Calls | SemanticCapability::AsyncSuspendResume
                ))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                "future activation obligation requires an exact suspension point",
            ));
        }
        if gap.discharge == SemanticGapDischarge::DataDependency
            && (!matches!(gap.subject, SemanticGapSubject::Value(_))
                || !matches!(
                    gap.capability,
                    SemanticCapability::Calls
                        | SemanticCapability::Values
                        | SemanticCapability::LocalFlow
                ))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                "data-dependency obligations require an exact withheld value",
            ));
        }
        if gap.discharge == SemanticGapDischarge::CreatingRealizationBindsCaptures
            && (gap.capability != SemanticCapability::Captures
                || gap.kind != SemanticGapKind::Unknown
                || !match gap.subject {
                    SemanticGapSubject::Procedure => true,
                    SemanticGapSubject::MemoryLocation(location) => procedure
                        .memory_locations
                        .get(location.index())
                        .is_some_and(|location| {
                            matches!(location.kind, MemoryLocationKind::Capture { .. })
                        }),
                    _ => false,
                })
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                "creating-realization capture obligations require an unknown capture environment or slot",
            ));
        }
        if gap.discharge == SemanticGapDischarge::CallResolution
            && !matches!(gap.subject, SemanticGapSubject::CallSite(_))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares a call-resolution discharge without a call-site subject",
                    gap.id
                ),
            ));
        }
        if gap.discharge == SemanticGapDischarge::RetainedEvaluationOrder
            && !matches!(gap.subject, SemanticGapSubject::Point)
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares a retained-evaluation-order discharge without a point subject",
                    gap.id
                ),
            ));
        }
        if gap.discharge == SemanticGapDischarge::RetainedControlTopology
            && (!matches!(gap.subject, SemanticGapSubject::Point)
                || !matches!(
                    (gap.capability, gap.kind),
                    (
                        SemanticCapability::NormalControlFlow
                            | SemanticCapability::ExceptionalControlFlow,
                        SemanticGapKind::Unknown
                    ) | (
                        SemanticCapability::ConcurrentSpawn,
                        SemanticGapKind::Unknown | SemanticGapKind::Unsupported
                    )
                ))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares retained control topology outside a point-scoped parent-control or exception-dispatch gap",
                    gap.id
                ),
            ));
        }
        if matches!(
            gap.discharge,
            SemanticGapDischarge::NonRejoiningExceptionalExit
                | SemanticGapDischarge::NonRejoiningExceptionalExitAfterInertDrops
        ) && (gap.capability != SemanticCapability::ExceptionalControlFlow
            || !matches!(
                gap.subject,
                SemanticGapSubject::Point
                    | SemanticGapSubject::Value(_)
                    | SemanticGapSubject::CleanupOwners(_)
            )
            || !matches!(
                gap.kind,
                SemanticGapKind::Unknown | SemanticGapKind::Unsupported
            ))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares a non-rejoining exceptional exit outside a point- or value-scoped unknown exceptional-control gap",
                    gap.id
                ),
            ));
        }
        if gap.discharge == SemanticGapDischarge::ImplicitDropExecution
            && (!matches!(
                (gap.capability, gap.kind),
                (
                    SemanticCapability::CleanupControlFlow
                        | SemanticCapability::ResourceManagement
                        | SemanticCapability::Calls,
                    SemanticGapKind::Unknown
                ) | (
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapKind::Unsupported
                )
            ) || !matches!(
                gap.subject,
                SemanticGapSubject::Point
                    | SemanticGapSubject::Value(_)
                    | SemanticGapSubject::CleanupOwners(_)
            ))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares implicit drop execution outside a cleanup, resource, call or exceptional drop omission",
                    gap.id
                ),
            ));
        }
        if gap.discharge == SemanticGapDischarge::ExitOnlyProcedureCompletion
            && (!matches!(
                (gap.capability, gap.subject),
                (
                    SemanticCapability::DeferredExecution | SemanticCapability::CleanupControlFlow,
                    SemanticGapSubject::Point
                ) | (
                    SemanticCapability::ExceptionalControlFlow,
                    SemanticGapSubject::Point
                        | SemanticGapSubject::Value(_)
                        | SemanticGapSubject::CleanupOwners(_)
                )
            ) || !matches!(
                gap.kind,
                SemanticGapKind::Unknown | SemanticGapKind::Unsupported
            ))
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares exit-only procedure completion outside a local unknown or unsupported deferred, cleanup, or exceptional-control gap",
                    gap.id
                ),
            ));
        }
        if gap.discharge == SemanticGapDischarge::RuntimeReadBehavior {
            let valid_subject = procedure.runtime_read(gap);
            if !valid_subject
                || !matches!(
                    gap.kind,
                    SemanticGapKind::Unknown | SemanticGapKind::Unsupported
                )
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "runtime-read gap {} must name its executable property or index load",
                        gap.id
                    ),
                ));
            }
        }
        if gap.kind == SemanticGapKind::Unproven
            && !matches!(
                procedure.evidence_rows[gap.evidence.index()].proof,
                ProofStatus::Unproven(_)
            )
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!("unproven gap {} cites proven evidence", gap.id),
            ));
        }
        validate_gap_capability(id, capabilities, gap)?;
        validate_gap_subject(id, procedure, &async_suspends, gap)?;
        if gap.discharge == SemanticGapDischarge::CanonicalIndexIdentity
            && !gap_certifies_canonical_index_identity(
                gap,
                &procedure.points,
                &procedure.memory_locations,
                &procedure.values,
            )
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} declares canonical index identity outside an unsupported index-memory gap whose point retains an access to its constant-indexed or aggregate location",
                    gap.id
                ),
            ));
        }
        if gap.discharge == SemanticGapDischarge::ModeledEffectPartition {
            let valid_partition = match (gap.capability, gap.subject, gap.kind) {
                (
                    SemanticCapability::IndexMemory,
                    SemanticGapSubject::Value(_),
                    SemanticGapKind::Unsupported,
                ) => {
                    gap.impacts == SemanticGapImpacts::single(SemanticGapImpact::HeapRead)
                        || gap.impacts == SemanticGapImpacts::single(SemanticGapImpact::HeapWrite)
                }
                (
                    SemanticCapability::FieldMemory,
                    SemanticGapSubject::MemoryLocation(location),
                    SemanticGapKind::Unknown,
                ) => {
                    // Exact member identity can leave declaration/type
                    // uncertainty without any unmodeled memory effects. Keep
                    // that claim on its concrete field access, never a dynamic
                    // property, dereference, or unrelated point.
                    gap.impacts == SemanticGapImpacts::NONE
                        && matches!(
                            procedure.memory_locations[location.index()].kind,
                            MemoryLocationKind::Field { .. }
                        )
                        && procedure.points[gap.point.index()].events.iter().any(|event| {
                            matches!(
                                event.effect,
                                SemanticEffect::MemoryLoad { kind: MemoryAccessKind::Field, location: found, .. }
                                    | SemanticEffect::MemoryStore { kind: MemoryAccessKind::Field, location: found, .. }
                                    if found == location
                            )
                        })
                }
                _ => false,
            };
            if !valid_partition {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} declares a modeled effect partition outside an isolated index-memory read/write or an exact field access with no memory impacts",
                        gap.id
                    ),
                ));
            }
        }
        validate_gap_impacts(id, gap)?;
        if (gap.kind == SemanticGapKind::ExceededBudget) != gap.budget.is_some() {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::GapContract,
                format!(
                    "gap {} must carry structured budget data exactly for an exceeded-budget outcome",
                    gap.id
                ),
            ));
        }
        gap_index.insert(procedure, gap)?;
    }

    let mut parameter_multiplicities = HashMap::default();
    let mut default_argument_ordinals = HashSet::default();
    for value in &procedure.values {
        validate_metadata(id, value.source, value.evidence, procedure, "value")?;
        if value.actual_borrow != crate::analyzer::semantic::ActualBorrowKind::Unknown
            && value.kind != SemanticValueKind::Address
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::ValueFlowContract,
                "actual borrow evidence requires an address value",
            ));
        }
        if let Some(StaticTypeOrigin::CallResult { call, ordinal }) = &value.static_type_origin {
            ensure_call_site(id, *call, procedure.call_sites.len(), "static type origin")?;
            if value.static_type_class != StaticTypeClass::Unknown
                || procedure.call_sites[call.index()]
                    .normal_result(*ordinal as usize)
                    .is_none()
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!(
                        "invalid static type origin {:?} on {:?}",
                        value.static_type_origin, value.id
                    ),
                ));
            }
        }
        match &value.kind {
            SemanticValueKind::Parameter {
                ordinal,
                multiplicity,
                ..
            } => {
                if parameter_multiplicities
                    .insert(*ordinal, multiplicity.clone())
                    .is_some()
                {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::CallContract,
                        format!("parameter ordinal {ordinal} is published more than once"),
                    ));
                }
            }
            SemanticValueKind::FloatingPoint { bits } if !f64::from_bits(*bits).is_finite() => {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::ValueFlowContract,
                    format!(
                        "floating constant {} is not a finite binary64 value",
                        value.id
                    ),
                ));
            }
            SemanticValueKind::DefaultArgument { ordinal }
                if !default_argument_ordinals.insert(*ordinal) =>
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!(
                        "default argument value for parameter ordinal {ordinal} is published more than once"
                    ),
                ));
            }
            _ => {}
        }
    }
    for ordinal in default_argument_ordinals {
        match parameter_multiplicities.get(&ordinal) {
            Some(FormalMultiplicity::One) => {}
            Some(FormalMultiplicity::Rest(_)) => {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!(
                        "default argument value for parameter ordinal {ordinal} names a rest formal"
                    ),
                ));
            }
            None => {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!(
                        "default argument value for parameter ordinal {ordinal} has no parameter formal"
                    ),
                ));
            }
        }
    }
    if !procedure.values.is_empty() {
        require_capability(id, capabilities, SemanticCapability::Values, "value rows")?;
    }

    for allocation in &procedure.allocations {
        ensure_point(
            id,
            allocation.point,
            procedure.points.len(),
            "allocation point",
        )?;
        ensure_value(
            id,
            allocation.result,
            procedure.values.len(),
            "allocation result",
        )?;
        validate_metadata(
            id,
            allocation.source,
            allocation.evidence,
            procedure,
            "allocation",
        )?;
    }
    if !procedure.allocations.is_empty() {
        require_capability(
            id,
            capabilities,
            SemanticCapability::Allocations,
            "allocation rows",
        )?;
    }

    for location in &procedure.memory_locations {
        validate_memory_location(procedures, procedure, location)?;
        require_capability(
            id,
            capabilities,
            memory_location_capability(&location.kind),
            "memory-location row",
        )?;
        validate_metadata(
            id,
            location.source,
            location.evidence,
            procedure,
            "memory location",
        )?;
    }

    for capture in &procedure.captures {
        validate_capture_row(procedures, procedure, capture, &gap_index)?;
        validate_metadata(id, capture.source, capture.evidence, procedure, "capture")?;
    }
    if !procedure.captures.is_empty() {
        require_capability(
            id,
            capabilities,
            SemanticCapability::Captures,
            "capture rows",
        )?;
    }
    validate_capture_consistency(procedure)?;

    crate::analyzer::semantic::validate_certified_indexed_writes(procedure).map_err(|reason| {
        SemanticIrError::procedure(id, SemanticIrErrorKind::MemoryContract, reason.to_string())
    })?;

    crate::analyzer::semantic::validate_call_dispositions(procedure).map_err(|reason| {
        SemanticIrError::procedure(id, SemanticIrErrorKind::CallContract, reason.to_string())
    })?;

    for call_site in &procedure.call_sites {
        validate_metadata(
            id,
            call_site.source,
            call_site.evidence,
            procedure,
            "call site",
        )?;
        validate_call_site(procedures, procedure_locators, procedure, call_site)?;
        if let Some(selection) = &call_site.member_selection {
            if selection.member.is_empty() || call_site.receiver.is_none() {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!(
                        "call site {} member selection requires a name and receiver",
                        call_site.id
                    ),
                ));
            }
            if let Some(place) = &selection.receiver_place {
                validate_semantic_place(key, procedure, place, "member selection receiver place")?;
            }
        }
        if call_site
            .arguments
            .iter()
            .filter(|argument| matches!(argument.expansion, CallArgumentExpansion::LastFormal))
            .count()
            > 1
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallContract,
                format!(
                    "call site {} has multiple last-formal arguments",
                    call_site.id
                ),
            ));
        }
        for argument in &call_site.arguments {
            if argument.keyword.is_some()
                && !matches!(
                    argument.expansion,
                    CallArgumentExpansion::Direct(ArgumentDomain::Keyword)
                )
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CallContract,
                    format!(
                        "call site {} argument value {} carries a keyword outside a direct keyword expansion",
                        call_site.id, argument.value
                    ),
                ));
            }
        }
    }
    if !procedure.call_sites.is_empty() {
        require_capability(
            id,
            capabilities,
            SemanticCapability::Calls,
            "call-site rows",
        )?;
    }
    validate_receiver_type_facts(procedure)?;
    validate_guarded_pattern_projections_indexed(procedure)?;

    validate_blocks(procedure)?;
    validate_point_source_sites(procedure)?;
    validate_loop_sites(procedure)?;
    let control_edges = validate_control_edges(capabilities, procedure, cancellation)?;
    validate_lifecycle_pointer_rows(
        key,
        procedures,
        procedure_locators,
        procedure,
        &control_edges,
    )?;
    validate_guard_facts(capabilities, procedure, &control_edges)?;
    validate_switch_facts(capabilities, procedure, &control_edges)?;
    validate_events(
        key,
        capabilities,
        procedures,
        procedure_locators,
        procedure,
        &gap_index,
        &control_edges,
    )?;
    find_boundaries(procedure)?;
    Ok(())
}

/// Receiver and associated-owner facts name an existing call site, at most once each, in
/// increasing call-site order so a consumer can seek one by binary search.
/// A fact with fewer than two segments or an empty name is not a qualified
/// type identity the file proved, so the producer must not publish it.
fn validate_receiver_type_facts(
    procedure: &ProcedureSemanticsParts,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    let mut previous: Option<CallSiteId> = None;
    for fact in &procedure.receiver_type_facts {
        ensure_index(
            id,
            "receiver type fact call site",
            fact.call_site.index(),
            procedure.call_sites.len(),
        )?;
        if previous.is_some_and(|previous| previous >= fact.call_site) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallContract,
                format!(
                    "receiver type facts are not in strictly increasing call-site order at call site {}",
                    fact.call_site
                ),
            ));
        }
        previous = Some(fact.call_site);
        if fact.receiver_type.len() < 2
            || fact.receiver_type.iter().any(|segment| segment.is_empty())
            || fact.member.is_empty()
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallContract,
                format!(
                    "receiver type fact for call site {} must carry at least two non-empty type segments and a member name, got {:?}.{:?}",
                    fact.call_site, fact.receiver_type, fact.member
                ),
            ));
        }
    }
    Ok(())
}

fn validate_loop_sites(procedure: &IndexedProcedure<'_>) -> Result<(), SemanticIrError> {
    for site in &procedure.loop_sites {
        validate_metadata(
            procedure.id,
            site.source,
            site.evidence,
            procedure,
            "loop site",
        )?;
        ensure_point(
            procedure.id,
            site.header,
            procedure.points.len(),
            "loop header",
        )?;
        ensure_point(procedure.id, site.body, procedure.points.len(), "loop body")?;
        if !has_exact_local_source_mapping(procedure, site.source)
            || !has_complete_source_proof(procedure, site.source, site.evidence)
        {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::SourceScope,
                format!(
                    "loop site at {:?} lacks an exact, complete source mapping {}",
                    site.header, site.source
                ),
            ));
        }
    }
    Ok(())
}

fn validate_point_source_sites(procedure: &IndexedProcedure<'_>) -> Result<(), SemanticIrError> {
    let entries = procedure
        .statement_entries
        .iter()
        .map(|site| (site.source, site.evidence, site.point, "statement entry"));
    let aliases = procedure.program_point_sources.iter().map(|site| {
        (
            site.source,
            site.evidence,
            site.point,
            "program point source",
        )
    });
    for (source, evidence, point, label) in entries.chain(aliases) {
        validate_metadata(procedure.id, source, evidence, procedure, label)?;
        ensure_point(procedure.id, point, procedure.points.len(), label)?;
        if !has_exact_local_source_mapping(procedure, source) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::SourceScope,
                format!("{label} {point:?} has a non-exact or foreign source mapping {source}"),
            ));
        }
        if !has_complete_source_proof(procedure, source, evidence) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::GapContract,
                format!("{label} {point:?} lacks complete source proof"),
            ));
        }
    }
    for site in &procedure.program_point_sources {
        if procedure.source_mappings[site.source.index()]
            .ast_identity
            .is_none()
        {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::SourceScope,
                format!(
                    "program point source {:?} lacks a structural identity",
                    site.point
                ),
            ));
        }
    }
    Ok(())
}

fn has_exact_local_source_mapping(
    procedure: &ProcedureSemanticsParts,
    source: SourceMappingId,
) -> bool {
    let mapping = &procedure.source_mappings[source.index()];
    mapping.kind == SourceMappingKind::Exact
        && mapping.locator.belongs_to_procedure(&procedure.locator)
}

fn has_complete_source_proof(
    procedure: &IndexedProcedure<'_>,
    source: SourceMappingId,
    evidence: EvidenceId,
) -> bool {
    let evidence = &procedure.evidence_rows[evidence.index()];
    evidence.proof == ProofStatus::Proven
        && evidence.completeness == EvidenceCompleteness::Complete
        && procedure.evidence_sources.contains(&(evidence.id, source))
}

fn validate_dense_rows(procedure: &ProcedureSemanticsParts) -> Result<(), SemanticIrError> {
    macro_rules! dense {
        ($rows:expr, $table:literal) => {
            for (expected, row) in $rows.iter().enumerate() {
                if row.id.index() != expected {
                    return Err(SemanticIrError::procedure(
                        procedure.id,
                        SemanticIrErrorKind::DenseId,
                        format!(
                            "{} row {expected} carries id {}; expected {expected}",
                            $table, row.id
                        ),
                    ));
                }
            }
        };
    }

    dense!(procedure.values, "values");
    dense!(procedure.allocations, "allocations");
    dense!(procedure.memory_locations, "memory_locations");
    dense!(procedure.captures, "captures");
    dense!(procedure.call_sites, "call_sites");
    dense!(procedure.source_mappings, "source_mappings");
    dense!(procedure.evidence_rows, "evidence");
    dense!(procedure.gaps, "gaps");
    dense!(procedure.blocks, "blocks");
    dense!(procedure.points, "points");
    dense!(procedure.guard_facts, "guard_facts");
    dense!(procedure.switch_facts, "switch_facts");
    dense!(procedure.pointer_origins, "pointer_origins");
    Ok(())
}

fn validate_guarded_pattern_projections_indexed(
    procedure: &IndexedProcedure<'_>,
) -> Result<(), SemanticIrError> {
    let mut linked_gaps = HashSet::default();
    for (ordinal, candidate) in procedure.guarded_pattern_projections.iter().enumerate() {
        if candidate.path.iter().any(|step| {
            matches!(
                step,
                PatternProjectionStep::Variant { .. } | PatternProjectionStep::Element
            )
        }) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::ValueFlowContract,
                "variant and element projections are endpoint-only and cannot enter guarded-pattern IR",
            ));
        }
        let valid_link = candidate.gap.is_none_or(|id| {
            linked_gaps.insert(id)
                && procedure.gaps.get(id.index()).is_some_and(|gap| {
                    gap.id == id
                        && gap.point == candidate.point
                        && gap.subject == SemanticGapSubject::Value(candidate.binder)
                        && gap.capability == SemanticCapability::Values
                        && gap.kind == SemanticGapKind::Unsupported
                        && gap.impacts.contains(SemanticGapImpact::ValueFlow)
                })
        });
        if !valid_link
            || candidate.ordinal as usize != ordinal
            || candidate.point.index() >= procedure.points.len()
            || candidate.whole_value.index() >= procedure.values.len()
            || candidate.binder.index() >= procedure.values.len()
            || candidate.pattern_source.index() >= procedure.source_mappings.len()
            || candidate.binder_source.index() >= procedure.source_mappings.len()
            || procedure.source_mappings[candidate.pattern_source.index()].kind
                != SourceMappingKind::Exact
            || procedure.source_mappings[candidate.pattern_source.index()]
                .locator
                .role()
                != SemanticRole::ProgramPoint
            || procedure.source_mappings[candidate.binder_source.index()].kind
                != SourceMappingKind::Exact
            || procedure.source_mappings[candidate.binder_source.index()]
                .locator
                .role()
                != SemanticRole::ProgramPoint
            || candidate.path.is_empty()
            || candidate.path.len() > 16
            || candidate.declared_path_len as usize != candidate.path.len()
            || candidate
                .path
                .iter()
                .any(|step| matches!(step, PatternProjectionStep::Named(name) if name.is_empty()))
            || candidate.status != PatternProjectionStatus::Unevaluated
            || procedure.values[candidate.binder.index()].source != candidate.binder_source
            || !procedure
                .pattern_gaps
                .contains(&(candidate.point, candidate.binder))
        {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::ValueFlowContract,
                format!("invalid unevaluated pattern projection {ordinal}"),
            ));
        }
    }
    Ok(())
}

/// Validate candidate structure and exact optional gap ownership after row decoding.
/// This grants no query-time admission or permission to discharge that gap.
pub fn validate_guarded_pattern_projections(
    procedure: &ProcedureSemanticsParts,
) -> Result<(), SemanticIrError> {
    let indexed = IndexedProcedure::new(procedure, &Default::default())?;
    validate_guarded_pattern_projections_indexed(&indexed)
}

fn validate_invalidation_target(
    procedure: &ProcedureSemanticsParts,
    target: PointerInvalidationTarget,
) -> Result<(), SemanticIrError> {
    match target {
        PointerInvalidationTarget::Pointer(pointer) => ensure_value(
            procedure.id,
            pointer,
            procedure.values.len(),
            "pointer-invalidation pointer value",
        ),
        PointerInvalidationTarget::Origin(origin) => ensure_index(
            procedure.id,
            "pointer-invalidation origin",
            origin.index(),
            procedure.pointer_origins.len(),
        ),
    }
}

fn validate_drop_behavior(
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    procedure: &ProcedureSemanticsParts,
    behavior: &DropBehavior,
    evidence: EvidenceId,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    match behavior {
        DropBehavior::Trivial => {
            let evidence = &procedure.evidence_rows[evidence.index()];
            if !evidence
                .proof
                .establishes_complete_evidence(&evidence.completeness)
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::LifecycleContract,
                    "a trivial drop requires proven complete evidence",
                ));
            }
        }
        DropBehavior::Destructor(targets) => {
            validate_target_resolution(
                id,
                procedures,
                procedure_locators,
                targets,
                &procedure.evidence_rows[evidence.index()].proof,
                "drop destructor target",
            )?;
        }
    }
    Ok(())
}

fn validate_lifecycle_pointer_rows(
    key: &SemanticArtifactKey,
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    procedure: &IndexedProcedure<'_>,
    control_edges: &ControlEdgeIndex,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    for node in procedure.cleanup_chains.nodes() {
        for entry in &node.actions {
            use crate::analyzer::semantic::cfg::ScopeCleanupAction;
            let (place, source, evidence) = match &entry.action {
                ScopeCleanupAction::Drop {
                    place,
                    behavior,
                    source,
                    evidence,
                } => {
                    validate_fact_metadata(id, *source, *evidence, procedure, "cleanup drop")?;
                    validate_drop_behavior(
                        procedures,
                        procedure_locators,
                        procedure,
                        behavior,
                        *evidence,
                    )?;
                    (place, *source, *evidence)
                }
                ScopeCleanupAction::ScopeEnd {
                    place,
                    source,
                    evidence,
                } => (place, *source, *evidence),
            };
            validate_semantic_place(key, procedure, place, "cleanup action place")?;
            validate_fact_metadata(id, source, evidence, procedure, "cleanup action")?;
            if let Some(incomplete) = &entry.incomplete {
                validate_fact_metadata(
                    id,
                    source,
                    incomplete.evidence,
                    procedure,
                    "cleanup incomplete",
                )?;
                let evidence = &procedure.evidence_rows[incomplete.evidence.index()];
                if evidence
                    .proof
                    .establishes_complete_evidence(&evidence.completeness)
                {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::PointerContract,
                        "an incomplete fact cannot cite proven complete evidence",
                    ));
                }
            }
        }
        for owner in &node.owners {
            ensure_value(id, owner.value, procedure.values.len(), "cleanup owner")?;
            validate_semantic_place(key, procedure, &owner.place, "cleanup owner place")?;
            validate_fact_metadata(id, owner.source, owner.evidence, procedure, "cleanup owner")?;
            if let Some(invalidation) = owner.invalidation {
                validate_invalidation_target(procedure, invalidation.target)?;
            }
        }
    }
    // Projection bounds and segment order are arena invariants, checked once
    // by CleanupChains construction for lowered and hydrated arenas alike.
    for anchor in procedure.cleanup_chains.anchors() {
        for (context, offset, len) in [
            (
                "cleanup drop offset",
                anchor.drop_offset,
                procedure.drops.len(),
            ),
            (
                "cleanup scope-end offset",
                anchor.scope_end_offset,
                procedure.scope_ends.len(),
            ),
            (
                "cleanup incomplete offset",
                anchor.incomplete_offset,
                procedure.incomplete_facts.len(),
            ),
            (
                "cleanup invalidation offset",
                anchor.pointer_invalidation_offset,
                procedure.pointer_invalidations.len(),
            ),
        ] {
            if offset as usize > len {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::OutOfBounds,
                    format!("{context} {offset} exceeds direct table length {len}"),
                ));
            }
        }
        ensure_point(
            id,
            anchor.point,
            procedure.points.len(),
            "cleanup anchor point",
        )?;
        ensure_point(
            id,
            anchor.destination,
            procedure.points.len(),
            "cleanup anchor destination",
        )?;
    }
    for fact in &procedure.drops {
        validate_semantic_place(key, procedure, &fact.place, "drop place")?;
        ensure_point(id, fact.point, procedure.points.len(), "drop point")?;
        validate_fact_metadata(id, fact.source, fact.evidence, procedure, "drop")?;
        validate_drop_behavior(
            procedures,
            procedure_locators,
            procedure,
            &fact.behavior,
            fact.evidence,
        )?;
    }

    for fact in &procedure.move_outs {
        validate_semantic_place(key, procedure, &fact.place, "move-out place")?;
        ensure_point(id, fact.point, procedure.points.len(), "move-out point")?;
        ensure_value(
            id,
            fact.source_value,
            procedure.values.len(),
            "move-out source value",
        )?;
        ensure_value(
            id,
            fact.target_value,
            procedure.values.len(),
            "move-out target value",
        )?;
        validate_fact_metadata(id, fact.source, fact.evidence, procedure, "move-out")?;
        let transfer_invalidation =
            procedure.points[fact.point.index()]
                .events
                .iter()
                .find_map(|event| match &event.effect {
                    SemanticEffect::ValueFlow {
                        kind:
                            ValueFlowKind::Transfer(ValueTransfer {
                                kind: TransferKind::Move { invalidation },
                                ..
                            }),
                        source,
                        target,
                    } if *source == fact.source_value && *target == fact.target_value => {
                        Some(*invalidation)
                    }
                    SemanticEffect::ValueFlow {
                        kind: ValueFlowKind::OwnershipUnknown,
                        source,
                        target,
                    } if *source == fact.source_value && *target == fact.target_value => {
                        Some(MoveInvalidation::Unknown)
                    }
                    _ => None,
                });
        let expected_invalidation = match fact.state_after {
            MoveOutState::Uninitialized | MoveOutState::PartiallyInitialized => {
                MoveInvalidation::Invalidated
            }
            MoveOutState::Unknown => MoveInvalidation::Unknown,
        };
        if transfer_invalidation != Some(expected_invalidation) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::LifecycleContract,
                format!(
                    "move-out at point {} does not match its source {} target {} move-transfer state",
                    fact.point, fact.source_value, fact.target_value
                ),
            ));
        }
    }

    for fact in &procedure.scope_ends {
        validate_semantic_place(key, procedure, &fact.place, "scope-end place")?;
        validate_fact_metadata(id, fact.source, fact.evidence, procedure, "scope end")?;
        match fact.at {
            ScopeEndAt::Point(point) => {
                ensure_point(id, point, procedure.points.len(), "scope-end point")?;
            }
            ScopeEndAt::Edge {
                source_point,
                target_point,
                kind,
            } => {
                ensure_point(
                    id,
                    source_point,
                    procedure.points.len(),
                    "scope-end edge source",
                )?;
                ensure_point(
                    id,
                    target_point,
                    procedure.points.len(),
                    "scope-end edge target",
                )?;
                if !control_edges.contains(source_point, target_point, kind) {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::LifecycleContract,
                        format!(
                            "scope end refers to missing {} edge {} -> {}",
                            kind.label(),
                            source_point,
                            target_point
                        ),
                    ));
                }
            }
        }
    }

    for origin in &procedure.pointer_origins {
        ensure_point(
            id,
            origin.point,
            procedure.points.len(),
            "pointer-origin point",
        )?;
        validate_fact_metadata(
            id,
            origin.source,
            origin.evidence,
            procedure,
            "pointer origin",
        )?;
        match &origin.kind {
            PointerOriginKind::StackPlace { place } => {
                validate_semantic_place(key, procedure, place, "stack pointer origin place")?;
            }
            PointerOriginKind::Allocation { allocation } => {
                ensure_allocation(
                    id,
                    *allocation,
                    procedure.allocations.len(),
                    "pointer-origin allocation",
                )?;
                if procedure.allocations[allocation.index()].point != origin.point {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::PointerContract,
                        format!(
                            "pointer origin {} does not name its allocation site's program point",
                            origin.id
                        ),
                    ));
                }
            }
        }
    }

    for fact in &procedure.pointer_aliases {
        ensure_point(
            id,
            fact.point,
            procedure.points.len(),
            "pointer-alias point",
        )?;
        ensure_value(
            id,
            fact.pointer,
            procedure.values.len(),
            "aliased pointer value",
        )?;
        ensure_index(
            id,
            "pointer-alias origin",
            fact.origin.index(),
            procedure.pointer_origins.len(),
        )?;
        if let PointerByteOffset::Value(value) = fact.byte_offset {
            ensure_value(id, value, procedure.values.len(), "pointer offset value")?;
        }
        if let PointerByteOffset::Range { minimum, maximum } = fact.byte_offset
            && minimum > maximum
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::PointerContract,
                "pointer byte-offset range has a minimum greater than its maximum",
            ));
        }
        validate_fact_metadata(id, fact.source, fact.evidence, procedure, "pointer alias")?;
    }

    for fact in &procedure.pointer_accesses {
        ensure_point(
            id,
            fact.point,
            procedure.points.len(),
            "pointer-access point",
        )?;
        ensure_value(
            id,
            fact.pointer,
            procedure.values.len(),
            "accessed pointer value",
        )?;
        if let PointerAccessWidth::ValueTimes { value, .. } = fact.width {
            ensure_value(
                id,
                value,
                procedure.values.len(),
                "pointer access width value",
            )?;
        }
        validate_fact_metadata(id, fact.source, fact.evidence, procedure, "pointer access")?;
    }

    for fact in &procedure.pointer_invalidations {
        ensure_point(
            id,
            fact.point,
            procedure.points.len(),
            "pointer-invalidation point",
        )?;
        validate_invalidation_target(procedure, fact.target)?;
        validate_fact_metadata(
            id,
            fact.source,
            fact.evidence,
            procedure,
            "pointer invalidation",
        )?;
    }

    for fact in &procedure.incomplete_facts {
        ensure_point(
            id,
            fact.point,
            procedure.points.len(),
            "incomplete-fact point",
        )?;
        match &fact.subject {
            SemanticIncompleteSubject::Procedure => {}
            SemanticIncompleteSubject::Place(place) => {
                validate_semantic_place(key, procedure, place, "incomplete-fact place")?;
            }
            SemanticIncompleteSubject::Value(value) => {
                ensure_value(id, *value, procedure.values.len(), "incomplete-fact value")?;
            }
            SemanticIncompleteSubject::PointerOrigin(origin) => {
                ensure_index(
                    id,
                    "incomplete-fact pointer origin",
                    origin.index(),
                    procedure.pointer_origins.len(),
                )?;
            }
        }
        if matches!(
            (fact.reason, &fact.subject),
            (
                SemanticIncompleteReason::Lifecycle(_),
                SemanticIncompleteSubject::PointerOrigin(_)
            )
        ) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::LifecycleContract,
                "a lifecycle incomplete reason cannot be attached to a pointer-origin subject",
            ));
        }
        validate_fact_metadata(id, fact.source, fact.evidence, procedure, "incomplete fact")?;
        let evidence = &procedure.evidence_rows[fact.evidence.index()];
        if evidence
            .proof
            .establishes_complete_evidence(&evidence.completeness)
        {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::PointerContract,
                "an incomplete fact cannot cite proven complete evidence",
            ));
        }
    }

    Ok(())
}

fn validate_semantic_place(
    key: &SemanticArtifactKey,
    procedure: &ProcedureSemanticsParts,
    place: &SemanticPlace,
    context: &str,
) -> Result<(), SemanticIrError> {
    match place {
        SemanticPlace::LocalBinding(locator) => {
            validate_locator_scope(key, procedure.id, context, locator)?;
            if locator.role() != SemanticRole::Value {
                return Err(SemanticIrError::procedure(
                    procedure.id,
                    SemanticIrErrorKind::LifecycleContract,
                    format!("{context} local binding does not use the value locator role"),
                ));
            }
        }
        SemanticPlace::MemoryLocation(location) => ensure_index(
            procedure.id,
            context,
            location.index(),
            procedure.memory_locations.len(),
        )?,
    }
    Ok(())
}

fn validate_fact_metadata(
    procedure: ProcedureId,
    source: SourceMappingId,
    evidence: EvidenceId,
    parts: &IndexedProcedure<'_>,
    context: &str,
) -> Result<(), SemanticIrError> {
    validate_metadata(procedure, source, evidence, parts, context)?;
    if !parts.evidence_sources.contains(&(evidence, source)) {
        return Err(SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::SourceScope,
            format!("{context} source mapping is absent from its evidence row"),
        ));
    }
    Ok(())
}

fn validate_switch_facts(
    capabilities: &SemanticCapabilities,
    procedure: &ProcedureSemanticsParts,
    control_edges: &ControlEdgeIndex,
) -> Result<(), SemanticIrError> {
    if procedure.switch_facts.is_empty() {
        return Ok(());
    }
    let id = procedure.id;
    require_capability(
        id,
        capabilities,
        SemanticCapability::SwitchFacts,
        "switch-fact rows",
    )?;
    for fact in &procedure.switch_facts {
        ensure_point(id, fact.point, procedure.points.len(), "switch point")?;
        validate_metadata(id, fact.source, fact.evidence, procedure, "switch fact")?;
        if let Some(selector) = fact.selector {
            ensure_value(id, selector, procedure.values.len(), "switch selector")?;
        }
        if fact.kind == SwitchFactKind::Expression && fact.selector.is_none() {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::SwitchContract,
                format!("expression switch {} has no selector", fact.id),
            ));
        }
        // `default_present` describes the source switch; `default_edge` is the
        // lowered edge into the default arm. An edge without a default is
        // invalid. A default without an edge is valid only when a constant
        // selector matched a label: the producer then records a
        // `ConstantBoolean(true)` guard on that label's case edge, like a
        // folded condition. Without the proof, a dropped default edge would
        // pass here and switch coverage would report the switch exhaustive.
        if fact.kind == SwitchFactKind::Expression {
            if fact.default_edge.is_some() && !fact.default_present {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::SwitchContract,
                    format!("switch {} has a default edge but no default", fact.id),
                ));
            }
            if fact.default_present
                && fact.default_edge.is_none()
                && !fact.cases.iter().any(|case| {
                    procedure.guard_facts.iter().any(|guard| {
                        guard.point == case.edge.source_point
                            && guard.predicate == (GuardPredicate::ConstantBoolean { value: true })
                            && guard.true_arm == Some(case.edge.arm)
                    })
                })
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::SwitchContract,
                    format!(
                        "switch {} has a default but no default edge and no folded constant-selector proof on a case edge",
                        fact.id
                    ),
                ));
            }
        }
        for case in &fact.cases {
            ensure_value(id, case.value, procedure.values.len(), "switch case value")?;
            validate_switch_edge(id, fact.id, case.edge, procedure, control_edges)?;
        }
        if let Some(edge) = fact.default_edge {
            validate_switch_edge(id, fact.id, edge, procedure, control_edges)?;
        }
    }
    Ok(())
}

fn validate_switch_edge(
    procedure_id: ProcedureId,
    switch_id: SwitchFactId,
    edge: SwitchEdgeParts,
    procedure: &ProcedureSemanticsParts,
    control_edges: &ControlEdgeIndex,
) -> Result<(), SemanticIrError> {
    ensure_point(
        procedure_id,
        edge.source_point,
        procedure.points.len(),
        "switch edge source",
    )?;
    ensure_point(
        procedure_id,
        edge.arm.target_point,
        procedure.points.len(),
        "switch edge target",
    )?;
    if !control_edges.contains(edge.source_point, edge.arm.target_point, edge.arm.kind) {
        return Err(SemanticIrError::procedure(
            procedure_id,
            SemanticIrErrorKind::SwitchContract,
            format!(
                "switch {switch_id} names absent edge {} -> {} ({})",
                edge.source_point,
                edge.arm.target_point,
                edge.arm.kind.label()
            ),
        ));
    }
    Ok(())
}

/// A guard contract violation, located at the guard's own source range so a
/// reader can find the construct the producer lowered wrongly (#11755).
fn guard_contract_error(
    procedure: &ProcedureSemanticsParts,
    source: SourceMappingId,
    detail: String,
) -> SemanticIrError {
    // `validate_metadata` already proved every guard's source mapping exists.
    let locator = &procedure.source_mappings[source.index()].locator;
    let span = locator.anchor().span();
    let location = format!(
        "{}:{}:{} (bytes {}..{})",
        locator.path().as_str(),
        span.start().line() + 1,
        span.start().byte_column() + 1,
        span.start_byte(),
        span.end_byte()
    );
    SemanticIrError::procedure(
        procedure.id,
        SemanticIrErrorKind::GuardContract,
        format!("{detail} at {location}"),
    )
}

/// Guard rows say something about control, so every id they name has to be one
/// this procedure owns (issue #2443).
///
/// Four rules, each closing a way a guard could be a lie rather than a fact:
///
/// * A declared arm must name an edge that actually leaves the guard's own
///   point. An arm pointing anywhere else would let a consumer exclude control
///   the guard never governed.
/// * The two arms must be different edges, because one edge cannot be both
///   outcomes of one decision.
/// * A subject, and a constant-equality guard's constant, must be values this
///   procedure defines; the constant must additionally be a constant value row,
///   so the predicate cannot name a runtime value and call it a constant.
/// * A procedure that publishes any guard row must declare the capability,
///   which is what makes an empty table readable.
fn validate_guard_facts(
    capabilities: &SemanticCapabilities,
    procedure: &ProcedureSemanticsParts,
    control_edges: &ControlEdgeIndex,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    if procedure.guard_facts.is_empty() {
        return Ok(());
    }
    require_capability(
        id,
        capabilities,
        SemanticCapability::GuardFacts,
        "guard-fact rows",
    )?;
    for guard in &procedure.guard_facts {
        ensure_point(id, guard.point, procedure.points.len(), "guard point")?;
        validate_metadata(id, guard.source, guard.evidence, procedure, "guard")?;
        for (arm, label) in [(guard.true_arm, "true"), (guard.false_arm, "false")] {
            let Some(arm) = arm else {
                continue;
            };
            ensure_point(
                id,
                arm.target_point,
                procedure.points.len(),
                "guard arm target",
            )?;
            if !control_edges.contains(guard.point, arm.target_point, arm.kind) {
                return Err(guard_contract_error(
                    procedure,
                    guard.source,
                    format!(
                        "guard {} declares a {label} arm {} -> {} ({}) that is not an edge of its own point",
                        guard.id,
                        guard.point,
                        arm.target_point,
                        arm.kind.label()
                    ),
                ));
            }
        }
        if let (Some(true_arm), Some(false_arm)) = (guard.true_arm, guard.false_arm)
            && true_arm == false_arm
        {
            return Err(guard_contract_error(
                procedure,
                guard.source,
                format!("guard {} declares one edge as both outcomes", guard.id),
            ));
        }
        if let Some(subject) = guard.subject {
            ensure_value(id, subject, procedure.values.len(), "guard subject")?;
        }
        if let GuardPredicate::ConstantEquality { constant, .. } = guard.predicate {
            ensure_value(id, constant, procedure.values.len(), "guard constant")?;
            if !procedure.values[constant.index()].kind.is_constant() {
                return Err(guard_contract_error(
                    procedure,
                    guard.source,
                    format!(
                        "guard {} compares against value {constant}, which is a {} rather than a constant",
                        guard.id,
                        procedure.values[constant.index()].kind.label()
                    ),
                ));
            }
        }
        if let GuardPredicate::OrderedIntegerComparison { constant, .. } = guard.predicate {
            let Some(subject) = guard.subject else {
                return Err(guard_contract_error(
                    procedure,
                    guard.source,
                    format!("ordered integer guard {} has no subject", guard.id),
                ));
            };
            ensure_value(id, subject, procedure.values.len(), "ordered guard subject")?;
            ensure_value(
                id,
                constant,
                procedure.values.len(),
                "ordered guard constant",
            )?;
            if !procedure.values[constant.index()]
                .kind
                .is_represented_integer()
            {
                return Err(guard_contract_error(
                    procedure,
                    guard.source,
                    format!(
                        "ordered integer guard {} compares against value {constant}, which is a {} rather than a represented integer",
                        guard.id,
                        procedure.values[constant.index()].kind.label()
                    ),
                ));
            }
        }
        if let GuardPredicate::OrderedFloatComparison { constant, .. } = guard.predicate {
            let Some(subject) = guard.subject else {
                return Err(guard_contract_error(
                    procedure,
                    guard.source,
                    format!("ordered floating guard {} has no subject", guard.id),
                ));
            };
            ensure_value(id, subject, procedure.values.len(), "ordered guard subject")?;
            ensure_value(
                id,
                constant,
                procedure.values.len(),
                "ordered guard constant",
            )?;
            if !matches!(
                procedure.values[constant.index()].kind,
                SemanticValueKind::FloatingPoint { .. }
            ) {
                return Err(guard_contract_error(
                    procedure,
                    guard.source,
                    format!(
                        "ordered floating guard {} compares against value {constant}, which is a {} rather than a represented floating constant",
                        guard.id,
                        procedure.values[constant.index()].kind.label()
                    ),
                ));
            }
        }
        if matches!(guard.predicate, GuardPredicate::NanComparison { .. })
            && guard.subject.is_none()
        {
            return Err(guard_contract_error(
                procedure,
                guard.source,
                format!("NaN comparison guard {} has no subject", guard.id),
            ));
        }
        match guard.predicate {
            GuardPredicate::InstanceOf { value, classes }
            | GuardPredicate::ExactClass { value, classes, .. } => {
                ensure_value(id, value, procedure.values.len(), "guarded value")?;
                ensure_value(id, classes, procedure.values.len(), "guard classes")?;
            }
            GuardPredicate::HasMember { value, member } => {
                ensure_value(id, value, procedure.values.len(), "guarded value")?;
                ensure_value(id, member, procedure.values.len(), "guard member")?;
            }
            GuardPredicate::Truthy { value } => {
                ensure_value(id, value, procedure.values.len(), "guarded value")?;
            }
            GuardPredicate::ValueEquality { left, right, .. }
            | GuardPredicate::ValueOrdering { left, right, .. } => {
                ensure_value(id, left, procedure.values.len(), "guard left operand")?;
                ensure_value(id, right, procedure.values.len(), "guard right operand")?;
            }
            GuardPredicate::ConstantBoolean { .. }
            | GuardPredicate::NullComparison { .. }
            | GuardPredicate::ConstantEquality { .. }
            | GuardPredicate::OrderedIntegerComparison { .. }
            | GuardPredicate::OrderedFloatComparison { .. }
            | GuardPredicate::NanComparison { .. }
            | GuardPredicate::Opaque { .. } => {}
        }
    }
    Ok(())
}

fn validate_memory_location(
    procedures: &[ProcedureValidation<'_>],
    procedure: &ProcedureSemanticsParts,
    location: &MemoryLocation,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    match &location.kind {
        MemoryLocationKind::Field { base, member } => {
            ensure_value(id, *base, procedure.values.len(), "field base")?;
            validate_memory_member_locator(id, member, "field member")?;
        }
        MemoryLocationKind::Property { base, .. } => {
            ensure_value(id, *base, procedure.values.len(), "property base")?;
        }
        MemoryLocationKind::Static { member } => {
            validate_memory_member_locator(id, member, "static member")?;
        }
        MemoryLocationKind::Index {
            base,
            index,
            constant_index,
            ..
        } => {
            ensure_value(id, *base, procedure.values.len(), "indexed base")?;
            if let Some(index) = index {
                ensure_value(id, *index, procedure.values.len(), "index value")?;
            }
            if constant_index.is_some()
                && index.is_none_or(|index| {
                    !procedure
                        .values
                        .get(index.index())
                        .is_some_and(|value| value.kind.is_constant())
                })
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::MemoryContract,
                    format!(
                        "indexed location {} has a constant magnitude without a constant index value",
                        location.id
                    ),
                ));
            }
        }
        MemoryLocationKind::Dereference { address } => {
            ensure_value(id, *address, procedure.values.len(), "dereference address")?;
        }
        MemoryLocationKind::LexicalCell { binding } => {
            ensure_value(id, *binding, procedure.values.len(), "lexical-cell binding")?;
        }
        MemoryLocationKind::Capture {
            lexical_parent,
            binding,
        } => {
            if let Some(binding) = binding {
                ensure_value(id, *binding, procedure.values.len(), "capture-slot binding")?;
            }
            ensure_index(
                id,
                "capture-slot lexical parent",
                lexical_parent.index(),
                procedures.len(),
            )?;
            if procedure.lexical_parent != Some(*lexical_parent) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CaptureContract,
                    format!(
                        "capture location {} names procedure {} as lexical parent, but procedure {} has parent {:?}",
                        location.id, lexical_parent, id, procedure.lexical_parent
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn index_async_suspends(
    procedure: &ProcedureSemanticsParts,
) -> Result<AsyncSuspendIndex, SemanticIrError> {
    let mut suspends = AsyncSuspendIndex::default();
    for point in &procedure.points {
        for event in &point.events {
            if let SemanticEffect::AsyncSuspend {
                normal_resume,
                exceptional_resume,
                ..
            } = event.effect
                && suspends
                    .insert(point.id, (normal_resume, exceptional_resume))
                    .is_some()
            {
                return Err(SemanticIrError::procedure(
                    procedure.id,
                    SemanticIrErrorKind::AsyncContract,
                    format!("point {} contains more than one async suspend", point.id),
                ));
            }
        }
    }
    Ok(suspends)
}

fn validate_gap_subject(
    procedure_id: ProcedureId,
    procedure: &ProcedureSemanticsParts,
    async_suspends: &AsyncSuspendIndex,
    gap: &SemanticGap,
) -> Result<(), SemanticIrError> {
    match gap.subject {
        SemanticGapSubject::Procedure
        | SemanticGapSubject::Point
        | SemanticGapSubject::FutureConstruction
        | SemanticGapSubject::FutureActivation => {}
        SemanticGapSubject::Value(value) => {
            ensure_value(
                procedure_id,
                value,
                procedure.values.len(),
                "gap subject value",
            )?;
        }
        SemanticGapSubject::CleanupOwners(segment) => {
            procedure
                .cleanup_chains
                .validate_segment(segment)
                .map_err(|error| {
                    SemanticIrError::procedure(
                        procedure_id,
                        SemanticIrErrorKind::AsyncContract,
                        format!("invalid cleanup gap segment: {error:?}"),
                    )
                })?;
        }
        SemanticGapSubject::MemoryLocation(location) => {
            ensure_location(
                procedure_id,
                location,
                procedure.memory_locations.len(),
                "gap subject memory location",
            )?;
        }
        SemanticGapSubject::Capture(capture) => {
            ensure_capture(
                procedure_id,
                capture,
                procedure.captures.len(),
                "gap subject capture",
            )?;
            if procedure.captures[capture.index()].point != gap.point
                || gap.capability != SemanticCapability::Captures
            {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} capture subject must use the binding point and captures capability",
                        gap.id
                    ),
                ));
            }
            let expected = (procedure.captures[capture.index()].mode == CaptureMode::Unknown)
                .then_some(SemanticGapKind::Unknown);
            if expected != Some(gap.kind) {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} outcome {} contradicts capture {} mode {}",
                        gap.id,
                        gap.kind.label(),
                        capture,
                        procedure.captures[capture.index()].mode.label()
                    ),
                ));
            }
        }
        SemanticGapSubject::CallSite(call_site) => {
            ensure_call_site(
                procedure_id,
                call_site,
                procedure.call_sites.len(),
                "gap subject call site",
            )?;
            if procedure.call_sites[call_site.index()].point != gap.point {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} point {} differs from subject call site {} point {}",
                        gap.id,
                        gap.point,
                        call_site,
                        procedure.call_sites[call_site.index()].point
                    ),
                ));
            }
            if gap.capability == SemanticCapability::Calls
                && required_gap_kind(&procedure.call_sites[call_site.index()].declared_targets)
                    != Some(gap.kind)
            {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} outcome {} contradicts call site {} target outcome {}",
                        gap.id,
                        gap.kind.label(),
                        call_site,
                        procedure.call_sites[call_site.index()]
                            .declared_targets
                            .label()
                    ),
                ));
            }
        }
        SemanticGapSubject::CallContinuation { call_site, kind } => {
            ensure_call_site(
                procedure_id,
                call_site,
                procedure.call_sites.len(),
                "gap subject call continuation",
            )?;
            if procedure.call_sites[call_site.index()].point != gap.point {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} point {} differs from subject call site {} point {}",
                        gap.id,
                        gap.point,
                        call_site,
                        procedure.call_sites[call_site.index()].point
                    ),
                ));
            }
            let expected = match kind {
                CallContinuationKind::Normal => SemanticCapability::NormalCallContinuation,
                CallContinuationKind::Exceptional => {
                    SemanticCapability::ExceptionalCallContinuation
                }
            };
            if gap.capability != expected {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} subject {} requires capability {}, found {}",
                        gap.id,
                        kind.label(),
                        expected.label(),
                        gap.capability.label()
                    ),
                ));
            }
            let continuation = match kind {
                CallContinuationKind::Normal => {
                    procedure.call_sites[call_site.index()].normal_continuation
                }
                CallContinuationKind::Exceptional => {
                    procedure.call_sites[call_site.index()].exceptional_continuation
                }
            };
            if continuation_gap_kind(continuation) != Some(gap.kind) {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} outcome {} contradicts call {} {} continuation outcome {}",
                        gap.id,
                        gap.kind.label(),
                        call_site,
                        kind.label(),
                        continuation.label()
                    ),
                ));
            }
        }
        SemanticGapSubject::AsyncContinuation { suspend, kind } => {
            ensure_point(
                procedure_id,
                suspend,
                procedure.points.len(),
                "gap subject async suspend",
            )?;
            if gap.point != suspend || gap.capability != SemanticCapability::AsyncSuspendResume {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} async-continuation subject must use its suspend point and async capability",
                        gap.id
                    ),
                ));
            }
            let Some((normal, exceptional)) = async_suspends.get(&suspend) else {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} names point {} as an async continuation source, but it has no async suspend",
                        gap.id, suspend
                    ),
                ));
            };
            let continuation = match kind {
                AsyncResumeKind::Normal => *normal,
                AsyncResumeKind::Exceptional => *exceptional,
            };
            if continuation_gap_kind(continuation) != Some(gap.kind) {
                return Err(SemanticIrError::procedure(
                    procedure_id,
                    SemanticIrErrorKind::GapContract,
                    format!(
                        "gap {} outcome {} contradicts suspend {} {} continuation outcome {}",
                        gap.id,
                        gap.kind.label(),
                        suspend,
                        kind.label(),
                        continuation.label()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_capture_consistency(
    procedure: &ProcedureSemanticsParts,
) -> Result<(), SemanticIrError> {
    let mut static_bindings = HashSet::default();
    let mut slot_modes = HashMap::default();
    for capture in &procedure.captures {
        let static_key = (
            capture.point,
            capture.callable,
            capture.environment,
            capture.target,
            capture.destination,
        );
        if !static_bindings.insert(static_key) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::CaptureContract,
                format!(
                    "capture {} duplicates a binding at point {} for callable {}, environment {}, and procedure {} location {}",
                    capture.id,
                    capture.point,
                    capture.callable,
                    capture.environment,
                    capture.target,
                    capture.destination
                ),
            ));
        }

        let slot = (capture.target, capture.destination);
        if let Some(previous) = slot_modes.insert(slot, capture.mode.clone())
            && previous != capture.mode
        {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::CaptureContract,
                format!(
                    "procedure {} capture slot {} has contradictory {} and {} modes",
                    capture.target,
                    capture.destination,
                    previous.label(),
                    capture.mode.label()
                ),
            ));
        }
    }
    Ok(())
}

fn validate_capture_row(
    procedures: &[ProcedureValidation<'_>],
    procedure: &ProcedureSemanticsParts,
    capture: &CaptureBinding,
    gaps: &GapIndex,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    ensure_point(id, capture.point, procedure.points.len(), "capture point")?;
    ensure_value(
        id,
        capture.callable,
        procedure.values.len(),
        "capturing callable",
    )?;
    ensure_index(
        id,
        "capture target procedure",
        capture.target.index(),
        procedures.len(),
    )?;
    if procedures[capture.target.index()].lexical_parent != Some(id) {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CaptureContract,
            format!(
                "capture {} targets procedure {}, which is not a lexical child",
                capture.id, capture.target
            ),
        ));
    }
    ensure_allocation(
        id,
        capture.environment,
        procedure.allocations.len(),
        "capture environment",
    )?;
    let target = &procedures[capture.target.index()];
    if capture.destination.index() >= target.memory_locations.len() {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CaptureContract,
            format!(
                "capture {} destination {} is outside target procedure {} memory-location table of length {}; creator-local locations cannot be used here",
                capture.id,
                capture.destination,
                capture.target,
                target.memory_locations.len()
            ),
        ));
    }
    match capture.captured {
        CaptureSource::Value(value) => {
            ensure_value(id, value, procedure.values.len(), "captured value")?;
            if matches!(
                &capture.mode,
                CaptureMode::SharedCell | CaptureMode::MutableCell
            ) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CaptureContract,
                    format!(
                        "capture {} uses {} mode with a value source; cell modes require a location",
                        capture.id,
                        capture.mode.label()
                    ),
                ));
            }
            if capture.mode == CaptureMode::Receiver
                && !matches!(
                    procedure.values[value.index()].kind,
                    SemanticValueKind::Receiver { .. }
                )
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CaptureContract,
                    format!(
                        "capture {} uses receiver mode with non-receiver value {}",
                        capture.id, value
                    ),
                ));
            }
        }
        CaptureSource::Location(location) => {
            ensure_location(
                id,
                location,
                procedure.memory_locations.len(),
                "captured location",
            )?;
            if matches!(
                &capture.mode,
                CaptureMode::Value | CaptureMode::Move | CaptureMode::Receiver
            ) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::CaptureContract,
                    format!(
                        "capture {} uses {} mode with a location source; snapshot, move, and receiver modes require a value",
                        capture.id,
                        capture.mode.label()
                    ),
                ));
            }
        }
    }
    if matches!(&capture.mode, CaptureMode::LanguageDefined(name) if name.is_empty()) {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CaptureContract,
            format!("capture {} has an empty language-defined mode", capture.id),
        ));
    }
    if capture.mode == CaptureMode::Unknown
        && gaps.fact_kind(
            capture.point,
            SemanticGapSubject::Capture(capture.id),
            SemanticCapability::Captures,
        ) != Some(SemanticGapKind::Unknown)
    {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::GapContract,
            format!(
                "capture {} has unknown mode without a subject-specific capture gap",
                capture.id
            ),
        ));
    }

    Ok(())
}

// Both ends must have passed local validation before inspecting capture rows.

fn validate_call_site(
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    procedure: &ProcedureSemanticsParts,
    call_site: &SemanticCallSite,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    ensure_point(id, call_site.point, procedure.points.len(), "call point")?;
    ensure_value(id, call_site.callee, procedure.values.len(), "callee")?;
    let callee = &procedure.values[call_site.callee.index()];
    if !matches!(callee.kind, SemanticValueKind::Callable) {
        let call_site_mapping = procedure
            .source_mappings
            .get(call_site.source.index())
            .map(|mapping| (mapping.locator.path(), mapping.locator.anchor()));
        let callee_mapping = procedure
            .source_mappings
            .get(callee.source.index())
            .map(|mapping| (mapping.locator.path(), mapping.locator.anchor()));
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallableContract,
            format!(
                "call site {} callee {} is not a callable value row; artifact_path={} procedure_anchor={:?} call_site_mapping={:?} callee_kind={} callee_mapping={:?}",
                call_site.id,
                call_site.callee,
                procedure.locator.path(),
                procedure.locator.anchor(),
                call_site_mapping,
                callee.kind.label(),
                callee_mapping
            ),
        ));
    }
    if let Some(receiver) = call_site.receiver {
        ensure_value(id, receiver, procedure.values.len(), "call receiver")?;
    }
    for argument in &call_site.arguments {
        ensure_value(id, argument.value, procedure.values.len(), "call argument")?;
    }
    if call_site.result.is_some() && !call_site.normal_results.is_empty() {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallContract,
            format!(
                "call site {} cannot publish both a singular result and indexed normal results",
                call_site.id
            ),
        ));
    }
    if call_site.normal_results.len() == 1 {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallContract,
            format!(
                "call site {} must use its singular result field for exactly one normal result",
                call_site.id
            ),
        ));
    }
    let mut distinct_results = HashSet::default();
    for result in &call_site.normal_results {
        ensure_value(id, *result, procedure.values.len(), "indexed call result")?;
        if !distinct_results.insert(*result) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallContract,
                format!(
                    "call site {} repeats indexed normal result {}",
                    call_site.id, result
                ),
            ));
        }
    }
    if let Some(result) = call_site.result {
        ensure_value(id, result, procedure.values.len(), "call result")?;
    }
    if let Some(thrown) = call_site.thrown {
        ensure_value(id, thrown, procedure.values.len(), "thrown call value")?;
    }
    if call_site.invocation_mode == CallInvocationMode::Detached
        && (call_site.normal_continuation.target().is_none()
            || call_site.exceptional_continuation != ControlContinuation::Absent
            || call_site.normal_result_values().next().is_some()
            || call_site.thrown.is_some())
    {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallContract,
            format!(
                "detached call site {} must continue normally without caller-local results, thrown values, or exceptional continuation",
                call_site.id
            ),
        ));
    }
    ensure_evidence(
        id,
        call_site.target_evidence,
        procedure.evidence_rows.len(),
        "call-site target evidence",
    )?;
    if let Some(normal) = call_site.normal_continuation.target() {
        ensure_point(
            id,
            normal,
            procedure.points.len(),
            "normal call continuation",
        )?;
    }
    if let Some(exceptional) = call_site.exceptional_continuation.target() {
        ensure_point(
            id,
            exceptional,
            procedure.points.len(),
            "exceptional call continuation",
        )?;
    }
    let normal = call_site.normal_continuation.target();
    let exceptional = call_site.exceptional_continuation.target();
    if normal == Some(call_site.point) || exceptional == Some(call_site.point) {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallContract,
            format!(
                "call site {} cannot continue at its own invocation point",
                call_site.id
            ),
        ));
    }
    validate_target_resolution(
        id,
        procedures,
        procedure_locators,
        &call_site.declared_targets,
        &procedure.evidence_rows[call_site.target_evidence.index()].proof,
        "call site declared target",
    )
}

fn validate_target_resolution(
    procedure: ProcedureId,
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    resolution: &CallableTargetResolution,
    proof: &ProofStatus,
    context: &str,
) -> Result<(), SemanticIrError> {
    if let CallableTargetResolution::Ambiguous(candidates) = resolution
        && candidates.len() < 2
    {
        return Err(SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::CallableContract,
            format!("{context} is ambiguous but has fewer than two candidates"),
        ));
    }

    if matches!(resolution, CallableTargetResolution::Proven(_))
        && !matches!(proof, ProofStatus::Proven)
    {
        return Err(SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::CallableContract,
            format!("{context} is proven but cites unproven evidence"),
        ));
    }
    if matches!(resolution, CallableTargetResolution::Unproven(_))
        && !matches!(proof, ProofStatus::Unproven(_))
    {
        return Err(SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::CallableContract,
            format!("{context} is unproven but cites proven evidence"),
        ));
    }

    let allows_unmaterialized = matches!(
        resolution,
        CallableTargetResolution::Unproven(_) | CallableTargetResolution::ExceededBudget(_)
    );
    let mut unique = HashSet::default();
    for target in resolution.candidates() {
        if !unique.insert(target) {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::CallableContract,
                format!("{context} contains a duplicate candidate"),
            ));
        }
        validate_foreign_target(procedure, procedures, procedure_locators, target, context)?;
        if matches!(target, CallableTarget::Unmaterialized(_)) && !allows_unmaterialized {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::CallableContract,
                format!(
                    "{context} may use an unmaterialized locator only for an unproven or budget-exceeded outcome"
                ),
            ));
        }
    }
    Ok(())
}

// Checks only the foreign identity carried by a candidate; unlike resolution
// shape and proof checks, these can be inspected before validating a body.
fn validate_foreign_target(
    procedure: ProcedureId,
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    target: &CallableTarget,
    context: &str,
) -> Result<(), SemanticIrError> {
    match target {
        CallableTarget::Artifact(_) => {}
        CallableTarget::Local(target) => {
            ensure_index(procedure, context, target.index(), procedures.len())?
        }
        CallableTarget::Unmaterialized(locator) => {
            validate_procedure_target_locator(procedure, procedures, locator, context)?;
            if let Some(materialized) = procedure_locators.get(locator) {
                return Err(SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::CallableContract,
                    format!(
                        "{context} marks the locator of materialized procedure {materialized} as unmaterialized; use its local ProcedureId"
                    ),
                ));
            }
            let owner = &procedures[procedure.index()].locator;
            if locator.mount() != owner.mount()
                || locator.path() != owner.path()
                || locator.language() != owner.language()
            {
                return Err(SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::CallableContract,
                    format!("{context} unmaterialized locator is outside the owning artifact"),
                ));
            }
        }
        CallableTarget::External(locator) => {
            validate_procedure_target_locator(procedure, procedures, locator, context)?;
            let owner = &procedures[procedure.index()].locator;
            if locator.mount() == owner.mount()
                && locator.path() == owner.path()
                && locator.language() == owner.language()
            {
                return Err(SemanticIrError::procedure(
                    procedure,
                    SemanticIrErrorKind::CallableContract,
                    format!(
                        "{context} uses an external locator in the owning artifact; exhaustive file procedures require a local ProcedureId"
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn validate_procedure_target_locator(
    procedure: ProcedureId,
    procedures: &[ProcedureValidation<'_>],
    locator: &SemanticLocator,
    context: &str,
) -> Result<(), SemanticIrError> {
    if locator.role() == SemanticRole::Procedure {
        return Ok(());
    }
    Err(SemanticIrError::procedure(
        procedure,
        SemanticIrErrorKind::LocatorRole,
        format!(
            "{context} locator has role {}, expected procedure (owner {})",
            locator.role().stable_label(),
            procedures[procedure.index()].id
        ),
    ))
}

fn is_direct_lexical_child(parent: &SemanticLocator, child: &SemanticLocator) -> bool {
    let parent_segments = parent.declaration().segments();
    let child_segments = child.declaration().segments();
    child_segments.len() == parent_segments.len().saturating_add(1)
        && child_segments.starts_with(parent_segments)
        && child_segments.last().is_some_and(|segment| {
            matches!(
                segment.kind(),
                DeclarationSegmentKind::Function
                    | DeclarationSegmentKind::Method
                    | DeclarationSegmentKind::Constructor
                    | DeclarationSegmentKind::Initializer
                    | DeclarationSegmentKind::LocalFunction
                    | DeclarationSegmentKind::Lambda
                    | DeclarationSegmentKind::Closure
                    | DeclarationSegmentKind::AnonymousCallable
            )
        })
}

fn validate_memory_member_locator(
    procedure: ProcedureId,
    locator: &SemanticLocator,
    context: &str,
) -> Result<(), SemanticIrError> {
    if locator.role() == SemanticRole::MemoryLocation {
        return Ok(());
    }
    Err(SemanticIrError::procedure(
        procedure,
        SemanticIrErrorKind::LocatorRole,
        format!(
            "{context} locator has role {}, expected memory_location",
            locator.role().stable_label()
        ),
    ))
}

fn validate_blocks(procedure: &ProcedureSemanticsParts) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    let mut membership = vec![None; procedure.points.len()];
    for block in &procedure.blocks {
        validate_metadata(id, block.source, block.evidence, procedure, "block")?;
        if block.points.is_empty() {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::BlockMembership,
                format!("block {} contains no program point", block.id),
            ));
        }
        for point in &block.points {
            ensure_point(id, *point, procedure.points.len(), "block member")?;
            if let Some(previous) = membership[point.index()].replace(block.id) {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::BlockMembership,
                    format!(
                        "program point {} appears in blocks {} and {}",
                        point, previous, block.id
                    ),
                ));
            }
            if procedure.points[point.index()].block != block.id {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::BlockMembership,
                    format!(
                        "block {} lists point {}, but the point names block {}",
                        block.id,
                        point,
                        procedure.points[point.index()].block
                    ),
                ));
            }
        }
    }
    for point in &procedure.points {
        ensure_block(
            id,
            point.block,
            procedure.blocks.len(),
            "program-point block",
        )?;
        if membership[point.id.index()] != Some(point.block) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::BlockMembership,
                format!("program point {} is not listed by its block", point.id),
            ));
        }
        validate_metadata(id, point.source, point.evidence, procedure, "program point")?;
    }
    Ok(())
}

fn validate_control_edges(
    capabilities: &SemanticCapabilities,
    procedure: &IndexedProcedure<'_>,
    cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
) -> Result<ControlEdgeIndex, SemanticIrError> {
    let id = procedure.id;
    // Exactly the old candidate predicate: subject and kind select eligible
    // gaps; every other compared field is part of the membership key.
    let mut edges = ControlEdgeIndex::default();
    let mut candidate_gaps = HashSet::default();
    for gap in &procedure.gaps {
        #[cfg(any(test, feature = "test-support"))]
        {
            edges.validation_steps += 1;
        }
        if cancellation.is_cancelled() {
            return Err(SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ));
        }
        if gap.subject == SemanticGapSubject::Point && gap.kind == SemanticGapKind::Unproven {
            candidate_gaps.insert((
                gap.point,
                gap.capability,
                gap.evidence,
                gap.source,
                gap.detail.as_ref(),
            ));
        }
    }
    for edge in &procedure.control_edges {
        #[cfg(any(test, feature = "test-support"))]
        {
            edges.validation_steps += 1;
        }
        if cancellation.is_cancelled() {
            return Err(SemanticIrError::artifact(
                SemanticIrErrorKind::Cancelled,
                "semantic validation cancelled",
            ));
        }
        require_capability(
            id,
            capabilities,
            control_edge_capability(edge.kind),
            "control edge",
        )?;
        ensure_point(
            id,
            edge.source_point,
            procedure.points.len(),
            "control-edge source",
        )?;
        ensure_point(
            id,
            edge.target_point,
            procedure.points.len(),
            "control-edge target",
        )?;
        validate_metadata(id, edge.source, edge.evidence, procedure, "control edge")?;
        let evidence = &procedure.evidence_rows[edge.evidence.index()];
        // Completeness on an edge is inherited point metadata, not route
        // quality. An unproven route requires its own scoped gap.
        if let ProofStatus::Unproven(reason) = &evidence.proof {
            let candidate_gap = candidate_gaps.contains(&(
                edge.target_point,
                control_edge_capability(edge.kind),
                edge.evidence,
                edge.source,
                reason.as_ref(),
            ));
            if !matches!(&evidence.completeness, EvidenceCompleteness::Partial(partial) if partial.as_ref() == reason.as_ref())
                || !procedure
                    .evidence_sources
                    .contains(&(edge.evidence, edge.source))
                || !candidate_gap
            {
                return Err(SemanticIrError::procedure(
                    id,
                    SemanticIrErrorKind::ControlFlowContract,
                    format!(
                        "{} edge {} -> {} requires matching Unproven + Partial evidence and a target-scoped gap",
                        edge.kind.label(),
                        edge.source_point,
                        edge.target_point
                    ),
                ));
            }
        }
        if !edges.insert(edge) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::DuplicateEdge,
                format!(
                    "duplicate {} edge {} -> {} with source {} and evidence {}",
                    edge.kind.label(),
                    edge.source_point,
                    edge.target_point,
                    edge.source,
                    edge.evidence,
                ),
            ));
        }
    }
    Ok(edges)
}

fn validate_events(
    key: &SemanticArtifactKey,
    capabilities: &SemanticCapabilities,
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    procedure: &IndexedProcedure<'_>,
    gaps: &GapIndex,
    control_edges: &ControlEdgeIndex,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    let mut allocation_events = vec![0_usize; procedure.allocations.len()];
    let mut capture_events = vec![0_usize; procedure.captures.len()];
    let mut invoke_events = vec![0_usize; procedure.call_sites.len()];
    let mut continuation_events = vec![[0_usize; 2]; procedure.call_sites.len()];
    let mut gap_events = vec![0_usize; procedure.gaps.len()];
    let mut callable_creations =
        HashSet::<(ProgramPointId, ValueId, AllocationId, ProcedureId)>::default();
    let mut suspends: HashMap<ProgramPointId, (ControlContinuation, ControlContinuation)> =
        HashMap::default();
    let mut resumes: HashMap<(ProgramPointId, AsyncResumeKind), Vec<ProgramPointId>> =
        HashMap::default();

    for point in &procedure.points {
        let mut control_splits = 0_usize;
        for (event_index, event) in point.events.iter().enumerate() {
            validate_metadata(id, event.source, event.evidence, procedure, "event")?;
            if is_control_splitting_effect(&event.effect) {
                control_splits += 1;
                if control_splits > 1 {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::ControlFlowContract,
                        format!(
                            "program point {} contains more than one control-splitting or terminating effect",
                            point.id
                        ),
                    ));
                }
            }
            match &event.effect {
                SemanticEffect::Entry
                | SemanticEffect::NormalExit
                | SemanticEffect::ExceptionalExit => {}
                SemanticEffect::Assignment { target, value } => {
                    ensure_value(id, *target, procedure.values.len(), "assignment target")?;
                    ensure_value(id, *value, procedure.values.len(), "assigned value")?;
                }
                SemanticEffect::AggregateInitializer {
                    aggregate,
                    selector,
                    value,
                } => {
                    ensure_value(
                        id,
                        *aggregate,
                        procedure.values.len(),
                        "aggregate initializer aggregate",
                    )?;
                    ensure_value(
                        id,
                        *value,
                        procedure.values.len(),
                        "aggregate initializer value",
                    )?;
                    validate_locator_scope(key, id, "aggregate initializer selector", selector)?;
                    validate_memory_member_locator(id, selector, "aggregate initializer selector")?;
                }
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => {
                    ensure_value(id, *source, procedure.values.len(), "value-flow source")?;
                    ensure_value(id, *target, procedure.values.len(), "value-flow target")?;
                    match kind {
                        ValueFlowKind::MemoryLoad { location } => {
                            if !procedure.memory_locations.get(location.index()).is_some_and(|row| {
                                matches!(row.kind, MemoryLocationKind::Dereference { address } if address == *source)
                            }) {
                                return Err(SemanticIrError::procedure(id, SemanticIrErrorKind::ValueFlowContract,
                                    "pointer memory load must name its address's dereference location"));
                            }
                        }
                        ValueFlowKind::BackingStore {
                            offset: BackingStoreOffset::Value(offset),
                        }
                        | ValueFlowKind::BackingStoreAlternative {
                            offset: BackingStoreOffset::Value(offset),
                            ..
                        } => {
                            ensure_value(
                                id,
                                *offset,
                                procedure.values.len(),
                                "backing-store offset",
                            )?;
                        }
                        ValueFlowKind::BackingStore { .. }
                        | ValueFlowKind::BackingStoreAlternative { .. }
                        | ValueFlowKind::Local
                        | ValueFlowKind::AddressOf
                        | ValueFlowKind::OwnershipUnknown
                        | ValueFlowKind::Transfer(_)
                        | ValueFlowKind::Parameter
                        | ValueFlowKind::Receiver
                        | ValueFlowKind::Return
                        | ValueFlowKind::IndexedReturn { .. }
                        | ValueFlowKind::IntegerOffset { .. }
                        | ValueFlowKind::ReferenceBoxing
                        | ValueFlowKind::ReferenceUnboxing
                        | ValueFlowKind::LanguageDefined
                        | ValueFlowKind::ByValueCapture => {}
                    }
                    validate_value_flow_kind(procedure, *kind, *source, *target)?;
                    if matches!(
                        kind,
                        ValueFlowKind::Transfer(_) | ValueFlowKind::OwnershipUnknown
                    ) {
                        let has_matching_assignment = event_index
                            .checked_sub(1)
                            .and_then(|assignment_index| point.events.get(assignment_index))
                            .is_some_and(|previous| {
                                matches!(
                                    previous.effect,
                                    SemanticEffect::Assignment {
                                        target: assignment_target,
                                        value: assignment_value,
                                    } if assignment_value == *source && assignment_target == *target
                                )
                            });
                        if !has_matching_assignment {
                            return Err(SemanticIrError::procedure(
                                id,
                                SemanticIrErrorKind::ValueFlowContract,
                                format!(
                                    "{} flow {source} -> {target} at point {} must immediately follow its matching assignment",
                                    kind.label(),
                                    point.id
                                ),
                            ));
                        }
                        if let ValueFlowKind::Transfer(transfer) = kind {
                            validate_transfer(procedure, *transfer, event.evidence, point.id)?;
                        }
                        if matches!(kind, ValueFlowKind::OwnershipUnknown) {
                            let paired_field_fact = procedure
                                .unknown_field_moves
                                .contains(&(point.id, *source, *target));
                            if !paired_field_fact {
                                return Err(SemanticIrError::procedure(
                                    id,
                                    SemanticIrErrorKind::LifecycleContract,
                                    format!(
                                        "ownership-unknown flow {source} -> {target} at point {} requires an Unknown move-out on its field place",
                                        point.id
                                    ),
                                ));
                            }
                        }
                    }
                    if let ValueFlowKind::BackingStoreAlternative { allocation, .. } = kind {
                        ensure_allocation(
                            id,
                            *allocation,
                            procedure.allocations.len(),
                            "backing-store alternative allocation",
                        )?;
                        let allocation_result = procedure.allocations[allocation.index()].result;
                        if allocation_result == *source || allocation_result == *target {
                            return Err(SemanticIrError::procedure(
                                id,
                                SemanticIrErrorKind::ValueFlowContract,
                                format!(
                                    "backing-store alternative allocation {} must have a separate hidden result from source {} and target {}",
                                    allocation, source, target
                                ),
                            ));
                        }
                    }
                }
                SemanticEffect::ValueUse { kind, value } => {
                    ensure_value(id, *value, procedure.values.len(), "used value")?;
                    if *kind == ValueUseKind::Unbind
                        && !procedure.values[value.index()].kind.is_binding()
                    {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::ValueFlowContract,
                            format!("unbind use names non-binding value {value}"),
                        ));
                    }
                }
                SemanticEffect::Allocation { allocation } => {
                    ensure_allocation(
                        id,
                        *allocation,
                        procedure.allocations.len(),
                        "allocation event",
                    )?;
                    let row = &procedure.allocations[allocation.index()];
                    if row.point != point.id {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::OutOfBounds,
                            format!(
                                "allocation {} is emitted at point {}, but its row names point {}",
                                allocation, point.id, row.point
                            ),
                        ));
                    }
                    allocation_events[allocation.index()] += 1;
                }
                SemanticEffect::MemoryLoad {
                    kind,
                    location,
                    result,
                } => {
                    ensure_location(
                        id,
                        *location,
                        procedure.memory_locations.len(),
                        "load location",
                    )?;
                    ensure_value(id, *result, procedure.values.len(), "load result")?;
                    validate_memory_access_kind(procedure, *location, *kind)?;
                }
                SemanticEffect::MemoryStore {
                    kind,
                    location,
                    value,
                } => {
                    ensure_location(
                        id,
                        *location,
                        procedure.memory_locations.len(),
                        "store location",
                    )?;
                    ensure_value(id, *value, procedure.values.len(), "stored value")?;
                    validate_memory_access_kind(procedure, *location, *kind)?;
                }
                SemanticEffect::Synchronization {
                    operation,
                    subject,
                    payload,
                } => {
                    ensure_value(
                        id,
                        *subject,
                        procedure.values.len(),
                        "synchronization subject",
                    )?;
                    match (operation, payload) {
                        (
                            SynchronizationOperation::ChannelSend,
                            Some(SynchronizationPayload::Send { value, .. }),
                        ) => ensure_value(
                            id,
                            *value,
                            procedure.values.len(),
                            "channel send payload",
                        )?,
                        (
                            SynchronizationOperation::ChannelReceive,
                            Some(SynchronizationPayload::Receive { result }),
                        ) => ensure_value(
                            id,
                            *result,
                            procedure.values.len(),
                            "channel receive result",
                        )?,
                        (SynchronizationOperation::ChannelClose, Some(_))
                        | (
                            SynchronizationOperation::ChannelSend,
                            Some(SynchronizationPayload::Receive { .. }),
                        )
                        | (
                            SynchronizationOperation::ChannelReceive,
                            Some(SynchronizationPayload::Send { .. }),
                        ) => {
                            return Err(SemanticIrError::procedure(
                                id,
                                SemanticIrErrorKind::EventContract,
                                format!(
                                    "{} synchronization at point {} has an incompatible payload role",
                                    operation.label(),
                                    point.id
                                ),
                            ));
                        }
                        (_, None) => {}
                    }
                }
                SemanticEffect::CallableCreation { result, callable } => {
                    validate_callable_value(
                        procedures,
                        procedure_locators,
                        procedure,
                        point.id,
                        *result,
                        callable,
                        gaps,
                        true,
                    )?;
                    if let Some(environment) = callable.environment {
                        for target in callable.targets.candidates() {
                            if let CallableTarget::Local(target) = target {
                                callable_creations.insert((
                                    point.id,
                                    *result,
                                    environment,
                                    *target,
                                ));
                            }
                        }
                    }
                }
                SemanticEffect::CallableReference { result, callable } => {
                    validate_callable_value(
                        procedures,
                        procedure_locators,
                        procedure,
                        point.id,
                        *result,
                        callable,
                        gaps,
                        false,
                    )?;
                }
                SemanticEffect::CaptureBind { capture } => {
                    ensure_capture(id, *capture, procedure.captures.len(), "capture event")?;
                    let row = &procedure.captures[capture.index()];
                    if row.point != point.id {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::CaptureContract,
                            format!(
                                "capture {} is bound at point {}, but its row names point {}",
                                capture, point.id, row.point
                            ),
                        ));
                    }
                    capture_events[capture.index()] += 1;
                }
                SemanticEffect::Invoke { call_site } => {
                    ensure_call_site(id, *call_site, procedure.call_sites.len(), "invoke event")?;
                    let row = &procedure.call_sites[call_site.index()];
                    if row.point != point.id {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::CallContract,
                            format!(
                                "call site {} is invoked at point {}, but its row names point {}",
                                call_site, point.id, row.point
                            ),
                        ));
                    }
                    invoke_events[call_site.index()] += 1;
                }
                SemanticEffect::CallContinuation { call_site, kind } => {
                    ensure_call_site(
                        id,
                        *call_site,
                        procedure.call_sites.len(),
                        "call continuation",
                    )?;
                    let row = &procedure.call_sites[call_site.index()];
                    let (continuation, slot) = match kind {
                        CallContinuationKind::Normal => (row.normal_continuation, 0),
                        CallContinuationKind::Exceptional => (row.exceptional_continuation, 1),
                    };
                    let Some(expected) = continuation.target() else {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::CallContract,
                            format!(
                                "{} continuation event for call {} contradicts {} continuation outcome",
                                kind.label(),
                                call_site,
                                continuation.label()
                            ),
                        ));
                    };
                    if expected != point.id {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::CallContract,
                            format!(
                                "{} continuation for call {} occurs at point {}, expected {}",
                                kind.label(),
                                call_site,
                                point.id,
                                expected
                            ),
                        ));
                    }
                    continuation_events[call_site.index()][slot] += 1;
                }
                SemanticEffect::ProcedureReturn { value } => {
                    if let Some(value) = value {
                        ensure_value(id, *value, procedure.values.len(), "returned value")?;
                    }
                }
                SemanticEffect::Throw { value } => {
                    if let Some(value) = value {
                        ensure_value(id, *value, procedure.values.len(), "thrown value")?;
                    }
                }
                SemanticEffect::AsyncSuspend {
                    awaited,
                    normal_resume,
                    exceptional_resume,
                } => {
                    if let Some(awaited) = awaited {
                        ensure_value(id, *awaited, procedure.values.len(), "awaited value")?;
                    }
                    if let Some(normal) = normal_resume.target() {
                        ensure_point(id, normal, procedure.points.len(), "normal async resume")?;
                    }
                    if let Some(exceptional) = exceptional_resume.target() {
                        ensure_point(
                            id,
                            exceptional,
                            procedure.points.len(),
                            "exceptional async resume",
                        )?;
                    }
                    let normal = normal_resume.target();
                    let exceptional = exceptional_resume.target();
                    if normal == Some(point.id) || exceptional == Some(point.id) {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::AsyncContract,
                            format!("suspend point {} cannot resume at itself", point.id),
                        ));
                    }
                    if suspends
                        .insert(point.id, (*normal_resume, *exceptional_resume))
                        .is_some()
                    {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::AsyncContract,
                            format!("point {} contains more than one async suspend", point.id),
                        ));
                    }
                }
                SemanticEffect::AsyncResume {
                    suspend,
                    kind,
                    result,
                } => {
                    ensure_point(
                        id,
                        *suspend,
                        procedure.points.len(),
                        "async suspend reference",
                    )?;
                    if let Some(result) = result {
                        ensure_value(id, *result, procedure.values.len(), "async result")?;
                    }
                    resumes.entry((*suspend, *kind)).or_default().push(point.id);
                }
                SemanticEffect::MemoryInterference => {
                    if point
                        .events
                        .first()
                        .is_none_or(|first| !std::ptr::eq(first, event))
                    {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::EventContract,
                            "memory interference must be the prefix effect of its point",
                        ));
                    }
                }
                SemanticEffect::Gap { gap } => {
                    ensure_gap(id, *gap, procedure.gaps.len(), "gap event")?;
                    let row = &procedure.gaps[gap.index()];
                    if row.point != point.id {
                        return Err(SemanticIrError::procedure(
                            id,
                            SemanticIrErrorKind::GapContract,
                            format!(
                                "gap {} is emitted at point {}, but its row names point {}",
                                gap, point.id, row.point
                            ),
                        ));
                    }
                    gap_events[gap.index()] += 1;
                }
            }
            for capability in effect_capabilities(&event.effect) {
                require_capability(id, capabilities, *capability, event.effect.label())?;
            }
        }
    }

    validate_exactly_once(id, "allocation", &allocation_events)?;
    validate_exactly_once(id, "capture", &capture_events)?;
    validate_exactly_once(id, "invoke", &invoke_events)?;
    validate_exactly_once(id, "gap", &gap_events)?;
    for (index, counts) in continuation_events.into_iter().enumerate() {
        let call_site = &procedure.call_sites[index];
        let expected = [
            usize::from(call_site.normal_continuation.target().is_some()),
            usize::from(call_site.exceptional_continuation.target().is_some()),
        ];
        if counts != expected {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallContract,
                format!(
                    "call site {index} continuation events do not match available arms; expected {} and {}, found {} and {}",
                    expected[0], expected[1], counts[0], counts[1]
                ),
            ));
        }
    }

    for call_site in &procedure.call_sites {
        validate_control_continuation(
            capabilities,
            procedure,
            gaps,
            control_edges,
            call_site.point,
            call_site.normal_continuation,
            SemanticGapSubject::CallContinuation {
                call_site: call_site.id,
                kind: CallContinuationKind::Normal,
            },
            SemanticCapability::NormalCallContinuation,
            ControlEdgeKind::Normal,
            "normal call continuation",
        )?;
        validate_control_continuation(
            capabilities,
            procedure,
            gaps,
            control_edges,
            call_site.point,
            call_site.exceptional_continuation,
            SemanticGapSubject::CallContinuation {
                call_site: call_site.id,
                kind: CallContinuationKind::Exceptional,
            },
            SemanticCapability::ExceptionalCallContinuation,
            ControlEdgeKind::Exceptional,
            "exceptional call continuation",
        )?;
        validate_complete_outgoing_topology(
            procedure,
            control_edges,
            call_site.point,
            usize::from(call_site.normal_continuation.target().is_some())
                + usize::from(call_site.exceptional_continuation.target().is_some()),
            "call",
        )?;
        require_resolution_gap(
            procedure,
            gaps,
            call_site.point,
            SemanticGapSubject::CallSite(call_site.id),
            SemanticCapability::Calls,
            &call_site.declared_targets,
        )?;
    }

    for capture in &procedure.captures {
        let matches_creation = callable_creations.contains(&(
            capture.point,
            capture.callable,
            capture.environment,
            capture.target,
        ));
        if !matches_creation {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CaptureContract,
                format!(
                    "capture {} has no same-point callable creation with matching body and environment",
                    capture.id
                ),
            ));
        }
    }

    validate_async_pairs(
        capabilities,
        procedure,
        gaps,
        control_edges,
        &suspends,
        &resumes,
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_callable_value(
    procedures: &[ProcedureValidation<'_>],
    procedure_locators: &ProcedureLocatorIndex,
    procedure: &ProcedureSemanticsParts,
    point: ProgramPointId,
    result: ValueId,
    callable: &CallableValue,
    gaps: &GapIndex,
    creation: bool,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    ensure_value(id, result, procedure.values.len(), "callable result")?;
    if !matches!(
        procedure.values[result.index()].kind,
        SemanticValueKind::Callable
    ) {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallableContract,
            format!("callable event result {result} is not a callable value row"),
        ));
    }
    match (creation, callable.kind) {
        (
            true,
            CallableReferenceKind::BoundMethod
            | CallableReferenceKind::UnboundMethod
            | CallableReferenceKind::ModuleQualified { .. }
            | CallableReferenceKind::TypeQualifiedMethod { .. }
            | CallableReferenceKind::StaticMethod
            | CallableReferenceKind::Constructor,
        ) => {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                format!(
                    "{} must be represented as a callable reference, not callable creation",
                    callable.kind.label()
                ),
            ));
        }
        (false, CallableReferenceKind::Lambda) => {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                "lambda evaluation must be represented as callable creation",
            ));
        }
        _ => {}
    }
    ensure_evidence(
        id,
        callable.target_evidence,
        procedure.evidence_rows.len(),
        "callable target evidence",
    )?;
    validate_target_resolution(
        id,
        procedures,
        procedure_locators,
        &callable.targets,
        &procedure.evidence_rows[callable.target_evidence.index()].proof,
        "callable target",
    )?;
    if creation {
        if callable.targets.candidates().len() > 1 {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                "callable creation cannot identify more than one nested executable body",
            ));
        }
        for target in callable.targets.candidates() {
            match target {
                CallableTarget::Local(target)
                    if procedures[target.index()].lexical_parent == Some(id) => {}
                CallableTarget::Local(target) => {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::CallableContract,
                        format!(
                            "callable creation targets procedure {}, which is not a lexical child",
                            target
                        ),
                    ));
                }
                CallableTarget::Unmaterialized(locator)
                    if is_direct_lexical_child(&procedure.locator, locator) => {}
                CallableTarget::Unmaterialized(_) => {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::CallableContract,
                        "unmaterialized callable creation target is not a direct lexical child",
                    ));
                }
                CallableTarget::External(_) | CallableTarget::Artifact(_) => {
                    return Err(SemanticIrError::procedure(
                        id,
                        SemanticIrErrorKind::CallableContract,
                        "callable creation must target a separate lexical-child procedure; existing declarations are callable references",
                    ));
                }
            }
        }
    }
    match callable.kind {
        CallableReferenceKind::ModuleQualified { qualifier } => {
            ensure_value(id, qualifier, procedure.values.len(), "module qualifier")?;
        }
        CallableReferenceKind::TypeQualifiedMethod { qualifier } => {
            ensure_value(id, qualifier, procedure.values.len(), "type qualifier")?;
        }
        _ => {}
    }
    match (callable.kind, callable.bound_receiver) {
        (CallableReferenceKind::BoundMethod, Some(receiver)) => {
            ensure_value(id, receiver, procedure.values.len(), "bound receiver")?;
        }
        (CallableReferenceKind::BoundMethod, None) => {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                "bound method reference is missing its evaluated receiver",
            ));
        }
        (_, Some(_)) => {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                format!(
                    "{} callable cannot carry a bound receiver",
                    callable.kind.label()
                ),
            ));
        }
        (_, None) => {}
    }
    if !creation && callable.environment.is_some() {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::CallableContract,
            "callable reference cannot allocate a capture environment",
        ));
    }
    if let Some(environment) = callable.environment {
        ensure_allocation(
            id,
            environment,
            procedure.allocations.len(),
            "callable environment",
        )?;
        if !matches!(
            procedure.allocations[environment.index()].kind,
            AllocationKind::ClosureEnvironment | AllocationKind::LanguageDefined(_)
        ) {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                format!(
                    "callable environment {} is not a closure-environment allocation",
                    environment
                ),
            ));
        }
        if procedure.allocations[environment.index()].point != point {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::CallableContract,
                format!(
                    "callable environment {} is allocated at point {}, not creation point {}",
                    environment,
                    procedure.allocations[environment.index()].point,
                    point
                ),
            ));
        }
    }
    require_resolution_gap(
        procedure,
        gaps,
        point,
        SemanticGapSubject::Value(result),
        SemanticCapability::CallableReferences,
        &callable.targets,
    )
}

fn validate_value_flow_kind(
    procedure: &ProcedureSemanticsParts,
    kind: ValueFlowKind,
    source: ValueId,
    target: ValueId,
) -> Result<(), SemanticIrError> {
    let source_kind = &procedure.values[source.index()].kind;
    let target_kind = &procedure.values[target.index()].kind;
    let valid = match kind {
        ValueFlowKind::Local
        | ValueFlowKind::AddressOf
        | ValueFlowKind::OwnershipUnknown
        | ValueFlowKind::Transfer(_)
        | ValueFlowKind::BackingStore { .. }
        | ValueFlowKind::IntegerOffset { .. }
        | ValueFlowKind::ReferenceBoxing
        | ValueFlowKind::BackingStoreAlternative { .. }
        | ValueFlowKind::ReferenceUnboxing => true,
        ValueFlowKind::Parameter => {
            matches!(source_kind, SemanticValueKind::Parameter { .. })
                || matches!(target_kind, SemanticValueKind::Parameter { .. })
        }
        ValueFlowKind::Receiver => {
            matches!(source_kind, SemanticValueKind::Receiver { .. })
                || matches!(target_kind, SemanticValueKind::Receiver { .. })
        }
        ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. } => {
            matches!(source_kind, SemanticValueKind::Return)
                || matches!(target_kind, SemanticValueKind::Return)
        }
        ValueFlowKind::MemoryLoad { .. }
        | ValueFlowKind::LanguageDefined
        | ValueFlowKind::ByValueCapture => true,
    };
    if !valid {
        return Err(SemanticIrError::procedure(
            procedure.id,
            SemanticIrErrorKind::ValueFlowContract,
            format!(
                "{} flow {} -> {} has no value row with that role",
                kind.label(),
                source,
                target
            ),
        ));
    }
    Ok(())
}

/// A transfer that admits uncertainty (an unknown move invalidation or an
/// unselected operation) must not ride on proven, complete evidence: the
/// contradiction would launder typed uncertainty into a certain fact.
fn validate_transfer(
    procedure: &ProcedureSemanticsParts,
    transfer: ValueTransfer,
    evidence: EvidenceId,
    point: ProgramPointId,
) -> Result<(), SemanticIrError> {
    if let TransferOperation::CallSite(call_site) = transfer.operation {
        ensure_call_site(
            procedure.id,
            call_site,
            procedure.call_sites.len(),
            "transfer operation",
        )?;
    }
    let admits_uncertainty = matches!(
        transfer.kind,
        TransferKind::Move {
            invalidation: MoveInvalidation::Unknown,
        }
    ) || transfer.operation == TransferOperation::Unknown;
    if admits_uncertainty {
        let row = &procedure.evidence_rows[evidence.index()];
        if row.proof == ProofStatus::Proven && row.completeness == EvidenceCompleteness::Complete {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::ValueFlowContract,
                format!(
                    "{} transfer at point {point} claims unknown invalidation or operation on proven, complete evidence",
                    transfer.kind.label()
                ),
            ));
        }
    }
    Ok(())
}

fn validate_memory_access_kind(
    procedure: &ProcedureSemanticsParts,
    location: MemoryLocationId,
    access: MemoryAccessKind,
) -> Result<(), SemanticIrError> {
    let location_kind = &procedure.memory_locations[location.index()].kind;
    let matches = matches!(
        (access, location_kind),
        (MemoryAccessKind::Field, MemoryLocationKind::Field { .. })
            | (
                MemoryAccessKind::Property,
                MemoryLocationKind::Property { .. }
            )
            | (MemoryAccessKind::Static, MemoryLocationKind::Static { .. })
            | (MemoryAccessKind::Index, MemoryLocationKind::Index { .. })
            | (
                MemoryAccessKind::Dereference,
                MemoryLocationKind::Dereference { .. }
            )
            | (
                MemoryAccessKind::LexicalCell,
                MemoryLocationKind::LexicalCell { .. }
            )
            | (
                MemoryAccessKind::Capture,
                MemoryLocationKind::Capture { .. }
            )
    );
    if !matches {
        return Err(SemanticIrError::procedure(
            procedure.id,
            SemanticIrErrorKind::MemoryContract,
            format!(
                "{} access names {} location {}",
                access.label(),
                location_kind.label(),
                location
            ),
        ));
    }
    Ok(())
}

fn required_gap_kind(resolution: &CallableTargetResolution) -> Option<SemanticGapKind> {
    match resolution {
        CallableTargetResolution::Proven(_) => None,
        CallableTargetResolution::Ambiguous(_) => Some(SemanticGapKind::Ambiguous),
        CallableTargetResolution::Unknown => Some(SemanticGapKind::Unknown),
        CallableTargetResolution::Unsupported => Some(SemanticGapKind::Unsupported),
        CallableTargetResolution::Unproven(_) => Some(SemanticGapKind::Unproven),
        CallableTargetResolution::ExceededBudget(_) => Some(SemanticGapKind::ExceededBudget),
    }
}

fn continuation_gap_kind(continuation: ControlContinuation) -> Option<SemanticGapKind> {
    match continuation {
        ControlContinuation::Target(_) | ControlContinuation::Absent => None,
        ControlContinuation::Unknown => Some(SemanticGapKind::Unknown),
        ControlContinuation::Unsupported => Some(SemanticGapKind::Unsupported),
        ControlContinuation::Unproven => Some(SemanticGapKind::Unproven),
        ControlContinuation::ExceededBudget => Some(SemanticGapKind::ExceededBudget),
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_control_continuation(
    capabilities: &SemanticCapabilities,
    procedure: &ProcedureSemanticsParts,
    gaps: &GapIndex,
    control_edges: &ControlEdgeIndex,
    source: ProgramPointId,
    continuation: ControlContinuation,
    subject: SemanticGapSubject,
    capability: SemanticCapability,
    edge_kind: ControlEdgeKind,
    context: &str,
) -> Result<(), SemanticIrError> {
    let outgoing_count = control_edges.outgoing_count(source, edge_kind);
    if let Some(target) = continuation.target() {
        require_capability(procedure.id, capabilities, capability, context)?;
        if outgoing_count != 1 || !control_edges.contains(source, target, edge_kind) {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::ControlFlowContract,
                format!(
                    "{context} requires exactly one {} edge {} -> {}; found {outgoing_count} outgoing edges of that kind",
                    edge_kind.label(),
                    source,
                    target
                ),
            ));
        }
    } else {
        if outgoing_count != 0 {
            return Err(SemanticIrError::procedure(
                procedure.id,
                SemanticIrErrorKind::ControlFlowContract,
                format!(
                    "{context} {} outcome forbids {} edges from point {}; found {outgoing_count}",
                    continuation.label(),
                    edge_kind.label(),
                    source
                ),
            ));
        }
        if continuation == ControlContinuation::Absent {
            require_capability(procedure.id, capabilities, capability, context)?;
        }
    }
    validate_expected_gap(
        procedure,
        gaps,
        source,
        subject,
        capability,
        continuation_gap_kind(continuation),
        context,
    )
}

fn validate_complete_outgoing_topology(
    procedure: &ProcedureSemanticsParts,
    control_edges: &ControlEdgeIndex,
    source: ProgramPointId,
    expected: usize,
    context: &str,
) -> Result<(), SemanticIrError> {
    let actual = control_edges.total_outgoing_count(source);
    if actual == expected {
        return Ok(());
    }
    Err(SemanticIrError::procedure(
        procedure.id,
        SemanticIrErrorKind::ControlFlowContract,
        format!(
            "{context} point {source} owns its complete outgoing topology; expected {expected} continuation edges, found {actual} total outgoing edges"
        ),
    ))
}

fn require_resolution_gap(
    procedure: &ProcedureSemanticsParts,
    gaps: &GapIndex,
    point: ProgramPointId,
    subject: SemanticGapSubject,
    capability: SemanticCapability,
    resolution: &CallableTargetResolution,
) -> Result<(), SemanticIrError> {
    validate_expected_gap(
        procedure,
        gaps,
        point,
        subject,
        capability,
        required_gap_kind(resolution),
        resolution.label(),
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_expected_gap(
    procedure: &ProcedureSemanticsParts,
    gaps: &GapIndex,
    point: ProgramPointId,
    subject: SemanticGapSubject,
    capability: SemanticCapability,
    expected: Option<SemanticGapKind>,
    context: &str,
) -> Result<(), SemanticIrError> {
    let actual = gaps.fact_kind(point, subject, capability);
    if actual == expected {
        return Ok(());
    }
    let expected = expected.map_or("none", SemanticGapKind::label);
    let actual = actual.map_or("none", SemanticGapKind::label);
    Err(SemanticIrError::procedure(
        procedure.id,
        SemanticIrErrorKind::GapContract,
        format!(
            "{context} outcome at point {point} requires gap {expected}, found {actual} for {}",
            capability.label()
        ),
    ))
}

fn validate_async_pairs(
    capabilities: &SemanticCapabilities,
    procedure: &ProcedureSemanticsParts,
    gaps: &GapIndex,
    control_edges: &ControlEdgeIndex,
    suspends: &HashMap<ProgramPointId, (ControlContinuation, ControlContinuation)>,
    resumes: &HashMap<(ProgramPointId, AsyncResumeKind), Vec<ProgramPointId>>,
) -> Result<(), SemanticIrError> {
    let id = procedure.id;
    for (suspend, (normal, exceptional)) in suspends {
        let normal_points = resumes
            .get(&(*suspend, AsyncResumeKind::Normal))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let exceptional_points = resumes
            .get(&(*suspend, AsyncResumeKind::Exceptional))
            .map(Vec::as_slice)
            .unwrap_or_default();
        let normal_matches = match normal.target() {
            Some(target) => normal_points == [target],
            None => normal_points.is_empty(),
        };
        let exceptional_matches = match exceptional.target() {
            Some(target) => exceptional_points == [target],
            None => exceptional_points.is_empty(),
        };
        if !normal_matches || !exceptional_matches {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::AsyncContract,
                format!(
                    "suspend point {} resume events do not match its normal {} and exceptional {} outcomes",
                    suspend,
                    normal.label(),
                    exceptional.label()
                ),
            ));
        }
        validate_control_continuation(
            capabilities,
            procedure,
            gaps,
            control_edges,
            *suspend,
            *normal,
            SemanticGapSubject::AsyncContinuation {
                suspend: *suspend,
                kind: AsyncResumeKind::Normal,
            },
            SemanticCapability::AsyncSuspendResume,
            ControlEdgeKind::AsyncNormal,
            "normal async resume",
        )?;
        validate_control_continuation(
            capabilities,
            procedure,
            gaps,
            control_edges,
            *suspend,
            *exceptional,
            SemanticGapSubject::AsyncContinuation {
                suspend: *suspend,
                kind: AsyncResumeKind::Exceptional,
            },
            SemanticCapability::AsyncSuspendResume,
            ControlEdgeKind::AsyncExceptional,
            "exceptional async resume",
        )?;
        validate_complete_outgoing_topology(
            procedure,
            control_edges,
            *suspend,
            usize::from(normal.target().is_some()) + usize::from(exceptional.target().is_some()),
            "async suspend",
        )?;
    }
    for ((suspend, _), points) in resumes {
        if !suspends.contains_key(suspend) || points.len() != 1 {
            return Err(SemanticIrError::procedure(
                id,
                SemanticIrErrorKind::AsyncContract,
                format!(
                    "async resume references absent or non-unique suspend point {}",
                    suspend
                ),
            ));
        }
    }
    if (!suspends.is_empty() || !resumes.is_empty()) && !procedure.properties.is_async {
        return Err(SemanticIrError::procedure(
            id,
            SemanticIrErrorKind::AsyncContract,
            "async suspend/resume events require an async procedure",
        ));
    }
    Ok(())
}

fn validate_exactly_once(
    procedure: ProcedureId,
    table: &str,
    counts: &[usize],
) -> Result<(), SemanticIrError> {
    for (index, count) in counts.iter().copied().enumerate() {
        if count != 1 {
            return Err(SemanticIrError::procedure(
                procedure,
                SemanticIrErrorKind::EventContract,
                format!("{table} row {index} must have exactly one event; found {count}"),
            ));
        }
    }
    Ok(())
}

pub(in crate::analyzer::semantic::ir) fn find_boundaries(
    procedure: &ProcedureSemanticsParts,
) -> Result<Boundaries, SemanticIrError> {
    let mut entry = None;
    let mut normal_exit = None;
    let mut exceptional_exit = None;
    let mut counts = [0_usize; 3];
    for point in &procedure.points {
        for event in &point.events {
            match event.effect {
                SemanticEffect::Entry => {
                    counts[0] += 1;
                    entry.get_or_insert(point.id);
                }
                SemanticEffect::NormalExit => {
                    counts[1] += 1;
                    normal_exit.get_or_insert(point.id);
                }
                SemanticEffect::ExceptionalExit => {
                    counts[2] += 1;
                    exceptional_exit.get_or_insert(point.id);
                }
                _ => {}
            }
        }
    }
    if counts != [1, 1, 1] {
        return Err(SemanticIrError::procedure(
            procedure.id,
            SemanticIrErrorKind::Boundary,
            format!(
                "expected exactly one entry, normal exit, and exceptional exit; found {}, {}, and {}",
                counts[0], counts[1], counts[2]
            ),
        ));
    }
    let entry = entry.expect("exactly one entry was counted");
    let normal_exit = normal_exit.expect("exactly one normal exit was counted");
    let exceptional_exit = exceptional_exit.expect("exactly one exceptional exit was counted");
    if entry == normal_exit || entry == exceptional_exit || normal_exit == exceptional_exit {
        return Err(SemanticIrError::procedure(
            procedure.id,
            SemanticIrErrorKind::Boundary,
            "entry, normal exit, and exceptional exit must be distinct program points",
        ));
    }
    Ok(Boundaries {
        entry,
        normal_exit,
        exceptional_exit,
    })
}

fn validate_metadata(
    procedure: ProcedureId,
    source: SourceMappingId,
    evidence: EvidenceId,
    parts: &ProcedureSemanticsParts,
    context: &str,
) -> Result<(), SemanticIrError> {
    ensure_source(procedure, source, parts.source_mappings.len(), context)?;
    ensure_evidence(procedure, evidence, parts.evidence_rows.len(), context)
}

fn ensure_index(
    procedure: ProcedureId,
    context: &str,
    index: usize,
    len: usize,
) -> Result<(), SemanticIrError> {
    if index < len {
        Ok(())
    } else {
        Err(SemanticIrError::procedure(
            procedure,
            SemanticIrErrorKind::OutOfBounds,
            format!("{context} id {index} is outside dense table length {len}"),
        ))
    }
}

macro_rules! ensure_local_id {
    ($name:ident, $id_ty:ty, $label:literal) => {
        fn $name(
            procedure: ProcedureId,
            id: $id_ty,
            len: usize,
            context: &str,
        ) -> Result<(), SemanticIrError> {
            ensure_index(
                procedure,
                &format!("{context} ({})", $label),
                id.index(),
                len,
            )
        }
    };
}

ensure_local_id!(ensure_block, BlockId, "block");
ensure_local_id!(ensure_point, ProgramPointId, "program point");
ensure_local_id!(ensure_value, ValueId, "value");
ensure_local_id!(ensure_allocation, AllocationId, "allocation");
ensure_local_id!(ensure_call_site, CallSiteId, "call site");
ensure_local_id!(ensure_location, MemoryLocationId, "memory location");
ensure_local_id!(ensure_capture, CaptureId, "capture");
ensure_local_id!(ensure_source, SourceMappingId, "source mapping");
ensure_local_id!(ensure_evidence, EvidenceId, "evidence");
ensure_local_id!(ensure_gap, SemanticGapId, "semantic gap");

fn require_artifact_capability(
    capabilities: &SemanticCapabilities,
    capability: SemanticCapability,
    context: &str,
) -> Result<(), SemanticIrError> {
    if capabilities.is_available(capability) {
        return Ok(());
    }
    Err(SemanticIrError::artifact(
        SemanticIrErrorKind::CapabilityContract,
        format!(
            "{context} emits {}, but the capability table marks it unsupported",
            capability.label()
        ),
    ))
}

fn require_capability(
    procedure: ProcedureId,
    capabilities: &SemanticCapabilities,
    capability: SemanticCapability,
    context: &str,
) -> Result<(), SemanticIrError> {
    if capabilities.is_available(capability) {
        return Ok(());
    }
    Err(SemanticIrError::procedure(
        procedure,
        SemanticIrErrorKind::CapabilityContract,
        format!(
            "{context} emits {}, but the capability table marks it unsupported",
            capability.label()
        ),
    ))
}

fn validate_gap_capability(
    procedure: ProcedureId,
    capabilities: &SemanticCapabilities,
    gap: &SemanticGap,
) -> Result<(), SemanticIrError> {
    let support = capabilities.support(gap.capability);
    let consistent = match gap.kind {
        SemanticGapKind::Unsupported => support != CapabilitySupport::Complete,
        SemanticGapKind::Ambiguous
        | SemanticGapKind::Unknown
        | SemanticGapKind::Unproven
        | SemanticGapKind::ExceededBudget => support != CapabilitySupport::Unsupported,
    };
    if consistent {
        return Ok(());
    }
    Err(SemanticIrError::procedure(
        procedure,
        SemanticIrErrorKind::CapabilityContract,
        format!(
            "{} gap for {} contradicts capability support {:?}",
            gap.kind.label(),
            gap.capability.label(),
            support
        ),
    ))
}

fn validate_gap_impacts(procedure: ProcedureId, gap: &SemanticGap) -> Result<(), SemanticIrError> {
    if gap.discharge == SemanticGapDischarge::ModeledEffectPartition {
        return Ok(());
    }
    let required =
        SemanticGapImpacts::for_gap_with_discharge(gap.capability, gap.subject, gap.discharge);
    let Some(missing) = required
        .iter()
        .find(|impact| !gap.impacts.contains(*impact))
    else {
        return Ok(());
    };
    Err(SemanticIrError::procedure(
        procedure,
        SemanticIrErrorKind::GapContract,
        format!(
            "gap {} for {} is missing mandatory {} impact",
            gap.id,
            gap.capability.label(),
            missing.label(),
        ),
    ))
}

fn memory_location_capability(kind: &MemoryLocationKind) -> SemanticCapability {
    match kind {
        MemoryLocationKind::Field { .. } => SemanticCapability::FieldMemory,
        MemoryLocationKind::Property { .. } => SemanticCapability::FieldMemory,
        MemoryLocationKind::Static { .. } => SemanticCapability::StaticMemory,
        MemoryLocationKind::Index { .. } => SemanticCapability::IndexMemory,
        MemoryLocationKind::Dereference { .. } => SemanticCapability::FieldMemory,
        MemoryLocationKind::LexicalCell { .. } => SemanticCapability::LocalFlow,
        MemoryLocationKind::Capture { .. } => SemanticCapability::Captures,
    }
}

fn memory_access_capability(kind: MemoryAccessKind) -> SemanticCapability {
    match kind {
        MemoryAccessKind::Field => SemanticCapability::FieldMemory,
        MemoryAccessKind::Property => SemanticCapability::FieldMemory,
        MemoryAccessKind::Static => SemanticCapability::StaticMemory,
        MemoryAccessKind::Index => SemanticCapability::IndexMemory,
        MemoryAccessKind::Dereference => SemanticCapability::FieldMemory,
        MemoryAccessKind::LexicalCell => SemanticCapability::LocalFlow,
        MemoryAccessKind::Capture => SemanticCapability::Captures,
    }
}

fn control_edge_capability(kind: ControlEdgeKind) -> SemanticCapability {
    match kind {
        ControlEdgeKind::Normal
        | ControlEdgeKind::ConditionalTrue
        | ControlEdgeKind::ConditionalFalse
        | ControlEdgeKind::SwitchCase
        | ControlEdgeKind::LoopBack => SemanticCapability::NormalControlFlow,
        ControlEdgeKind::Exceptional => SemanticCapability::ExceptionalControlFlow,
        ControlEdgeKind::Cleanup => SemanticCapability::CleanupControlFlow,
        ControlEdgeKind::AsyncNormal | ControlEdgeKind::AsyncExceptional => {
            SemanticCapability::AsyncSuspendResume
        }
    }
}

fn is_control_splitting_effect(effect: &SemanticEffect) -> bool {
    matches!(
        effect,
        SemanticEffect::NormalExit
            | SemanticEffect::ExceptionalExit
            | SemanticEffect::Invoke { .. }
            | SemanticEffect::ProcedureReturn { .. }
            | SemanticEffect::Throw { .. }
            | SemanticEffect::AsyncSuspend { .. }
    )
}

fn effect_capabilities(effect: &SemanticEffect) -> &'static [SemanticCapability] {
    match effect {
        SemanticEffect::Entry => &[SemanticCapability::EntryBoundary],
        SemanticEffect::NormalExit => &[SemanticCapability::NormalExitBoundary],
        SemanticEffect::ExceptionalExit => &[SemanticCapability::ExceptionalExitBoundary],
        SemanticEffect::Assignment { .. } => {
            &[SemanticCapability::Assignments, SemanticCapability::Values]
        }
        SemanticEffect::AggregateInitializer { .. } => &[SemanticCapability::Values],
        SemanticEffect::ValueFlow { kind, .. } => match kind {
            ValueFlowKind::Local
            | ValueFlowKind::AddressOf
            | ValueFlowKind::OwnershipUnknown
            | ValueFlowKind::Transfer(_)
            | ValueFlowKind::BackingStore { .. }
            | ValueFlowKind::IntegerOffset { .. }
            | ValueFlowKind::ReferenceBoxing
            | ValueFlowKind::BackingStoreAlternative { .. }
            | ValueFlowKind::ReferenceUnboxing => {
                &[SemanticCapability::Values, SemanticCapability::LocalFlow]
            }
            ValueFlowKind::Parameter => &[
                SemanticCapability::Values,
                SemanticCapability::ParameterFlow,
            ],
            ValueFlowKind::Receiver => {
                &[SemanticCapability::Values, SemanticCapability::ReceiverFlow]
            }
            ValueFlowKind::Return | ValueFlowKind::IndexedReturn { .. } => {
                &[SemanticCapability::Values, SemanticCapability::ReturnFlow]
            }
            ValueFlowKind::MemoryLoad { .. }
            | ValueFlowKind::LanguageDefined
            | ValueFlowKind::ByValueCapture => {
                &[SemanticCapability::Values, SemanticCapability::LocalFlow]
            }
        },
        SemanticEffect::ValueUse { .. } => &[SemanticCapability::Values],
        SemanticEffect::Allocation { .. } => &[SemanticCapability::Allocations],
        SemanticEffect::MemoryLoad { kind, .. } | SemanticEffect::MemoryStore { kind, .. } => {
            match memory_access_capability(*kind) {
                SemanticCapability::FieldMemory => {
                    &[SemanticCapability::Values, SemanticCapability::FieldMemory]
                }
                SemanticCapability::StaticMemory => {
                    &[SemanticCapability::Values, SemanticCapability::StaticMemory]
                }
                SemanticCapability::IndexMemory => {
                    &[SemanticCapability::Values, SemanticCapability::IndexMemory]
                }
                SemanticCapability::LocalFlow => {
                    &[SemanticCapability::Values, SemanticCapability::LocalFlow]
                }
                SemanticCapability::Captures => {
                    &[SemanticCapability::Values, SemanticCapability::Captures]
                }
                _ => unreachable!("memory access maps only to memory capabilities"),
            }
        }
        SemanticEffect::Synchronization { .. } => &[
            SemanticCapability::Values,
            SemanticCapability::Synchronization,
        ],
        SemanticEffect::CallableCreation { .. } | SemanticEffect::CallableReference { .. } => &[
            SemanticCapability::Values,
            SemanticCapability::CallableReferences,
        ],
        SemanticEffect::CaptureBind { .. } => &[SemanticCapability::Captures],
        SemanticEffect::Invoke { .. } => &[SemanticCapability::Calls],
        SemanticEffect::CallContinuation { kind, .. } => match kind {
            CallContinuationKind::Normal => &[SemanticCapability::NormalCallContinuation],
            CallContinuationKind::Exceptional => &[SemanticCapability::ExceptionalCallContinuation],
        },
        SemanticEffect::ProcedureReturn { .. } => &[SemanticCapability::ReturnFlow],
        SemanticEffect::Throw { .. } => &[SemanticCapability::ExceptionalControlFlow],
        SemanticEffect::AsyncSuspend { .. } | SemanticEffect::AsyncResume { .. } => {
            &[SemanticCapability::AsyncSuspendResume]
        }
        SemanticEffect::Gap { .. } | SemanticEffect::MemoryInterference => &[],
    }
}

#[doc(hidden)]
pub fn measure_procedure_work(procedure: &ProcedureSemanticsParts) -> SemanticWork {
    measure_base_procedure_work(procedure)
        .conservative_add(measure_guarded_procedure_work(procedure))
}

fn measure_guarded_procedure_work(procedure: &ProcedureSemanticsParts) -> SemanticWork {
    if let Some((alternate, candidates)) = procedure.candidate_macro_alternate_parts() {
        measure_guarded_alternate_work(alternate, candidates.len())
    } else {
        SemanticWork::default()
    }
}

/// Census one guarded alternate adds to the base artifact it is attached to.
pub(super) fn measure_guarded_alternate_work(
    alternate: &ProcedureSemanticsParts,
    candidates: usize,
) -> SemanticWork {
    let mut census = measure_base_procedure_work(alternate);
    census.procedures = 0;
    census.nested_entries = census.nested_entries.saturating_add(candidates);
    census
}

pub(super) fn measure_base_procedure_work(procedure: &ProcedureSemanticsParts) -> SemanticWork {
    let mut work = SemanticWork {
        procedures: 1,
        ..SemanticWork::default()
    };
    work.values = work.values.saturating_add(procedure.values.len());
    work.allocations = work.allocations.saturating_add(procedure.allocations.len());
    work.memory_locations = work
        .memory_locations
        .saturating_add(procedure.memory_locations.len());
    work.captures = work.captures.saturating_add(procedure.captures.len());
    work.call_sites = work.call_sites.saturating_add(procedure.call_sites.len());
    work.source_mappings = work
        .source_mappings
        .saturating_add(procedure.source_mappings.len());
    work.evidence = work.evidence.saturating_add(procedure.evidence_rows.len());
    work.gaps = work.gaps.saturating_add(procedure.gaps.len());
    work.blocks = work.blocks.saturating_add(procedure.blocks.len());
    work.program_points = work.program_points.saturating_add(procedure.points.len());
    work.control_edges = work
        .control_edges
        .saturating_add(procedure.control_edges.len());
    // A guard row is bounded by the decision points that already spend the
    // program-point dimension, so it is charged as a retained nested entry
    // rather than as a budget dimension of its own.
    work.nested_entries = work
        .nested_entries
        .saturating_add(procedure.certified_indexed_writes().len())
        .saturating_add(procedure.certified_calls().len())
        .saturating_add(procedure.source_range_holes.len())
        .saturating_add(procedure.statement_entries.len())
        .saturating_add(procedure.program_point_sources.len())
        .saturating_add(procedure.loop_sites.len())
        .saturating_add(procedure.guard_facts.len())
        .saturating_add(procedure.cleanup_chains.stored_entries())
        .saturating_add(procedure.drops.len())
        .saturating_add(procedure.move_outs.len())
        .saturating_add(procedure.scope_ends.len())
        .saturating_add(procedure.pointer_origins.len())
        .saturating_add(procedure.pointer_aliases.len())
        .saturating_add(procedure.pointer_accesses.len())
        .saturating_add(procedure.pointer_invalidations.len())
        .saturating_add(procedure.incomplete_facts.len())
        .saturating_add(
            procedure
                .guarded_pattern_projections
                .iter()
                .fold(0usize, |count, candidate| {
                    count.saturating_add(candidate.path.len().saturating_add(1))
                }),
        )
        .saturating_add(procedure.switch_facts.iter().fold(0usize, |total, fact| {
            total.saturating_add(fact.cases.len().saturating_add(1))
        }));
    // The frozen CFG retains two point-indexed offset arrays plus one
    // incoming procedure-local edge ID per canonical rich edge.
    let adjacency_entries = procedure
        .points
        .len()
        .saturating_add(1)
        .saturating_mul(2)
        .saturating_add(procedure.control_edges.len());
    work.nested_entries = work.nested_entries.saturating_add(adjacency_entries);
    for candidate in &procedure.guarded_pattern_projections {
        for step in &candidate.path {
            if let PatternProjectionStep::Named(name) = step {
                account_text(name, &mut work);
            }
        }
    }

    // The locator is retained once on the procedure and once as the key
    // in the artifact's locator index.
    account_locator(&procedure.locator, &mut work);
    account_locator(&procedure.locator, &mut work);

    for value in &procedure.values {
        match &value.kind {
            SemanticValueKind::LanguageDefined(name) => account_text(name, &mut work),
            SemanticValueKind::ConstantString(payload) => account_text(payload, &mut work),
            SemanticValueKind::Parameter {
                multiplicity, name, ..
            } => {
                if let Some(name) = name {
                    account_text(name, &mut work);
                }
                if let FormalMultiplicity::Rest(ArgumentDomain::LanguageDefined(domain)) =
                    multiplicity
                {
                    account_text(domain, &mut work);
                }
            }
            SemanticValueKind::Local
            | SemanticValueKind::Receiver { .. }
            | SemanticValueKind::DefaultArgument { .. }
            | SemanticValueKind::Return
            | SemanticValueKind::Temporary
            | SemanticValueKind::Address
            | SemanticValueKind::Null
            | SemanticValueKind::Boolean(_)
            | SemanticValueKind::UnsignedInteger(_)
            | SemanticValueKind::SignedInteger(_)
            | SemanticValueKind::FloatingPoint { .. }
            | SemanticValueKind::Constant
            | SemanticValueKind::Exception
            | SemanticValueKind::Callable
            | SemanticValueKind::AwaitResult => {}
        }
    }
    for allocation in &procedure.allocations {
        if let AllocationKind::LanguageDefined(name) = &allocation.kind {
            account_text(name, &mut work);
        }
    }
    for location in &procedure.memory_locations {
        match &location.kind {
            MemoryLocationKind::Field { member, .. } | MemoryLocationKind::Static { member } => {
                account_locator(member, &mut work)
            }
            MemoryLocationKind::Property { key, .. } => account_text(key, &mut work),
            MemoryLocationKind::Index { .. }
            | MemoryLocationKind::Dereference { .. }
            | MemoryLocationKind::LexicalCell { .. }
            | MemoryLocationKind::Capture { .. } => {}
        }
    }
    for capture in &procedure.captures {
        if let CaptureMode::LanguageDefined(name) = &capture.mode {
            account_text(name, &mut work);
        }
    }
    for call_site in &procedure.call_sites {
        work.nested_entries = work
            .nested_entries
            .saturating_add(call_site.arguments.len());
        for argument in &call_site.arguments {
            if let Some(keyword) = &argument.keyword {
                account_text(keyword, &mut work);
            }
            if let Some(ArgumentDomain::LanguageDefined(name)) = argument.expansion.domain() {
                account_text(name, &mut work);
            }
        }
        if let Some(selection) = &call_site.member_selection {
            work.nested_entries = work.nested_entries.saturating_add(1);
            account_text(&selection.member, &mut work);
            if let Some(place) = &selection.receiver_place {
                account_place(place, &mut work);
            }
        }
        account_target_resolution(&call_site.declared_targets, &mut work);
    }
    for mapping in &procedure.source_mappings {
        account_locator(&mapping.locator, &mut work);
    }
    for node in procedure.cleanup_chains.nodes() {
        for entry in &node.actions {
            match &entry.action {
                crate::analyzer::semantic::cfg::ScopeCleanupAction::Drop {
                    place,
                    behavior,
                    ..
                } => {
                    account_place(place, &mut work);
                    if let DropBehavior::Destructor(targets) = behavior {
                        account_target_resolution(targets, &mut work);
                    }
                }
                crate::analyzer::semantic::cfg::ScopeCleanupAction::ScopeEnd { place, .. } => {
                    account_place(place, &mut work);
                }
            }
        }
        for entry in &node.owners {
            account_place(&entry.place, &mut work);
        }
    }
    for fact in &procedure.drops {
        account_place(&fact.place, &mut work);
        if let DropBehavior::Destructor(targets) = &fact.behavior {
            account_target_resolution(targets, &mut work);
        }
    }
    for fact in &procedure.move_outs {
        account_place(&fact.place, &mut work);
    }
    for fact in &procedure.scope_ends {
        account_place(&fact.place, &mut work);
    }
    for fact in &procedure.receiver_type_facts {
        work.nested_entries = work.nested_entries.saturating_add(fact.receiver_type.len());
        for segment in &fact.receiver_type {
            account_text(segment, &mut work);
        }
        account_text(&fact.member, &mut work);
    }
    for origin in &procedure.pointer_origins {
        if let PointerOriginKind::StackPlace { place } = &origin.kind {
            account_place(place, &mut work);
        }
    }
    for fact in &procedure.incomplete_facts {
        if let SemanticIncompleteSubject::Place(place) = &fact.subject {
            account_place(place, &mut work);
        }
    }
    for evidence in &procedure.evidence_rows {
        work.nested_entries = work.nested_entries.saturating_add(evidence.sources.len());
        if let ProofStatus::Unproven(detail) = &evidence.proof {
            account_text(detail, &mut work);
        }
        if let EvidenceCompleteness::Partial(detail) = &evidence.completeness {
            account_text(detail, &mut work);
        }
    }
    for gap in &procedure.gaps {
        account_text(&gap.detail, &mut work);
    }
    for block in &procedure.blocks {
        work.nested_entries = work.nested_entries.saturating_add(block.points.len());
    }
    for point in &procedure.points {
        work.events = work.events.saturating_add(point.events.len());
        for event in &point.events {
            match &event.effect {
                SemanticEffect::CallableCreation { callable, .. }
                | SemanticEffect::CallableReference { callable, .. } => {
                    account_target_resolution(&callable.targets, &mut work);
                }
                SemanticEffect::Entry
                | SemanticEffect::NormalExit
                | SemanticEffect::ExceptionalExit
                | SemanticEffect::Assignment { .. }
                | SemanticEffect::AggregateInitializer { .. }
                | SemanticEffect::ValueFlow { .. }
                | SemanticEffect::ValueUse { .. }
                | SemanticEffect::Allocation { .. }
                | SemanticEffect::MemoryLoad { .. }
                | SemanticEffect::MemoryStore { .. }
                | SemanticEffect::CaptureBind { .. }
                | SemanticEffect::Invoke { .. }
                | SemanticEffect::CallContinuation { .. }
                | SemanticEffect::ProcedureReturn { .. }
                | SemanticEffect::Throw { .. }
                | SemanticEffect::AsyncSuspend { .. }
                | SemanticEffect::AsyncResume { .. }
                | SemanticEffect::Synchronization { .. }
                | SemanticEffect::Gap { .. }
                | SemanticEffect::MemoryInterference => {}
            }
        }
    }
    work
}

/// Count the actual indexed gap and edge visits without requiring unrelated
/// procedure contracts in this construction-complexity regression.
#[cfg(any(test, feature = "test-support"))]
pub fn control_edge_validation_work_for_test(
    capabilities: &SemanticCapabilities,
    procedure: &ProcedureSemanticsParts,
) -> Result<(usize, usize), SemanticIrError> {
    let indexed = IndexedProcedure::new(procedure, &Default::default())?;
    let index = validate_control_edges(capabilities, &indexed, &Default::default())?;
    Ok((index.exact.len(), index.validation_steps))
}

/// Deterministic construction visits and indexed membership answers for the
/// procedure-local construction regression harness.
#[cfg(any(test, feature = "test-support"))]
pub fn construction_membership_work_for_test(
    parts: &ProcedureSemanticsParts,
) -> ([usize; 4], [Vec<bool>; 4]) {
    let index = IndexedProcedure::new(parts, &Default::default()).unwrap();
    let runtime = parts
        .gaps
        .iter()
        .filter(|gap| gap.discharge == SemanticGapDischarge::RuntimeReadBehavior)
        .map(|gap| index.runtime_read(gap))
        .collect();
    let patterns = parts
        .guarded_pattern_projections
        .iter()
        .map(|candidate| {
            index
                .pattern_gaps
                .contains(&(candidate.point, candidate.binder))
        })
        .collect();
    let moves = parts
        .points
        .iter()
        .flat_map(|point| {
            point.events.iter().filter_map(|event| {
                if let SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::OwnershipUnknown,
                    source,
                    target,
                } = event.effect
                {
                    Some(
                        index
                            .unknown_field_moves
                            .contains(&(point.id, source, target)),
                    )
                } else {
                    None
                }
            })
        })
        .collect();
    let evidence = parts
        .move_outs
        .iter()
        .map(|fact| {
            index
                .evidence_sources
                .contains(&(fact.evidence, fact.source))
        })
        .collect();
    (
        index.construction_steps,
        [runtime, patterns, moves, evidence],
    )
}
