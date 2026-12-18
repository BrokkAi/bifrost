//! Private iterative construction mechanics for procedure-local CFGs.
pub use brokk_bifrost_semantic_api::analyzer::semantic::cfg::{
    CleanupRegionId, CompletionKind, ScopeCleanupAction,
};

use crate::analyzer::semantic::ir::{
    CleanupActionCursor, CleanupActionEntry, CleanupAnchor, CleanupAnchorPurpose,
    CleanupChainBuilder, CleanupChainNode, CleanupChainNodeId, CleanupEntryRef, CleanupOwnerEntry,
    CleanupProjectionId, CleanupSegment,
};
use brokk_bifrost_core::hash::HashMap;

use brokk_bifrost_core::hash::HashSet;

use crate::analyzer::semantic::AllocationId;

use crate::analyzer::semantic::AllocationKind;

use crate::analyzer::semantic::AllocationSite;

use crate::analyzer::semantic::BasicBlock;

use crate::analyzer::semantic::BlockId;

use crate::analyzer::semantic::CallReceiverTypeFact;

use crate::analyzer::semantic::CaptureBinding;

use crate::analyzer::semantic::CaptureId;

use crate::analyzer::semantic::CaptureMode;

use crate::analyzer::semantic::ControlEdge;

use crate::analyzer::semantic::ControlEdgeKind;

#[cfg(test)]
use crate::analyzer::semantic::DropBehavior;

use crate::analyzer::semantic::DropFact;

use crate::analyzer::semantic::{Evidence, EvidenceCompleteness, ProofStatus, SourceMappingKind};

use crate::analyzer::semantic::EvidenceId;

use crate::analyzer::semantic::GuardFactParts;

use crate::analyzer::semantic::GuardId;

use crate::analyzer::semantic::LoopSite;

use crate::analyzer::semantic::MemoryLocation;

use crate::analyzer::semantic::MemoryLocationId;

use crate::analyzer::semantic::MemoryLocationKind;

use crate::analyzer::semantic::ProcedureSemanticsParts;

use crate::analyzer::semantic::ProgramPoint;

use crate::analyzer::semantic::ProgramPointId;

use crate::analyzer::semantic::ScopeEndAt;

use crate::analyzer::semantic::ScopeEndFact;

use crate::analyzer::semantic::SemanticBudget;

use crate::analyzer::semantic::SemanticBudgetExceeded;

use crate::analyzer::semantic::SemanticCallSite;

use crate::analyzer::semantic::SemanticEffect;

use crate::analyzer::semantic::SemanticEvent;

use crate::analyzer::semantic::SemanticGap;

use crate::analyzer::semantic::SemanticLocator;

use crate::analyzer::semantic::SemanticPlace;

use crate::analyzer::semantic::SemanticValue;

use crate::analyzer::semantic::SemanticWork;

use crate::analyzer::semantic::SourceMapping;

use crate::analyzer::semantic::SourceMappingId;

use crate::analyzer::semantic::ProgramPointSourceSite;
use crate::analyzer::semantic::StatementEntrySite;

use crate::analyzer::semantic::SwitchFactId;

use crate::analyzer::semantic::SwitchFactParts;

use crate::analyzer::semantic::ValueFlowKind;

use crate::analyzer::semantic::ValueId;

use crate::analyzer::semantic::construction_memory;

use super::construction_memory::ConstructionReservation;
use brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded;

/// Why one builder census call or scratch admission stopped construction.
/// A refused row census is the resident-lane stop; a refused execution-memory
/// reservation is the typed memory stop. Neither is ever retried or followed
/// by a fallback (#9440 H-rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuilderAdmissionError {
    Rows(SemanticBudgetExceeded),
    Memory(MemoryBudgetExceeded),
    /// A procedure-local index cannot be represented in its stored width.
    IndexOverflow(&'static str),
}

impl brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict for BuilderAdmissionError {
    fn reuse_verdict(&self) -> brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict {
        use brokk_bifrost_core::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
        match self {
            Self::Memory(error) => error.reuse_verdict(),
            Self::Rows(_) => ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal),
            Self::IndexOverflow(_) => ReuseVerdict::ExecutionDependent(ExecutionCause::Other),
        }
    }
}

impl From<SemanticBudgetExceeded> for BuilderAdmissionError {
    fn from(error: SemanticBudgetExceeded) -> Self {
        Self::Rows(error)
    }
}

#[derive(Debug, Clone)]
struct PendingPoint {
    events: Vec<SemanticEvent>,
    source: SourceMappingId,
    evidence: EvidenceId,
}

/// Mutable graph mechanics used by language-specific iterative lowerers.
///
/// The adapter owns syntax interpretation. This builder owns dense allocation,
/// continuation scopes, prospective budget checks, deterministic block
/// derivation, and the final construction parts consumed by the artifact
/// validator.
#[doc(hidden)]
pub struct ProcedureCfgBuilder {
    parts: ProcedureSemanticsParts,
    points: Vec<PendingPoint>,
    scopes: Vec<ScopeFrame>,
    #[cfg(debug_assertions)]
    scope_cleanup_actions: HashMap<ScopeFrameId, Vec<CleanupActionEntry>>,
    region_scopes: HashMap<CleanupRegionId, ScopeFrameId>,
    cleanup_specializations: HashMap<CleanupKey, ProgramPointId>,
    cleanup_chains: CleanupChainBuilder,
    cleanup_scopes: Vec<PendingCleanupScope>,
    // Base projections remain reusable for sparse moved-owner exclusions (#12490).
    gap_base_projections:
        HashMap<(CleanupChainNodeId, Option<CleanupChainNodeId>, bool), Option<CleanupChainNodeId>>,
    gap_exit_nodes: HashSet<(ProgramPointId, CleanupChainNodeId)>,
    gap_exit_owners: HashSet<(ProgramPointId, crate::analyzer::semantic::ValueId)>,
    gaps_by_point_capability: HashMap<
        (
            ProgramPointId,
            crate::analyzer::semantic::SemanticCapability,
        ),
        Vec<usize>,
    >,
    merged_gap_reasons: HashMap<crate::analyzer::semantic::SemanticGapId, Vec<std::sync::Arc<str>>>,
    lifetime_coverage: HashSet<(ProgramPointId, CleanupChainNodeId)>,
    cleanup_plans: HashMap<CleanupPlanKey, ProgramPointId>,
    /// Incoming-edge summary per target point: count and first source/kind.
    /// Maintained in `add_point`/`add_edge` so sole-predecessor checks are
    /// O(1) without hashing every edge.
    predecessors: Vec<(u32, Option<(ProgramPointId, ControlEdgeKind)>)>,
    budget_snapshot: SemanticBudget,
    /// Scratch bytes reserved from the request's execution memory: what dies
    /// at `finish_with_work`. Grows as the builder grows; released at finish.
    scratch_memory: ConstructionReservation,
    /// Parts bytes reserved from the request's execution memory: what moves
    /// into the artifact. Travels with the parts through validation and
    /// publication; released only after the retention charge (H1) or resized
    /// in place when retention refuses (H3).
    parts_memory: ConstructionReservation,
    /// Scratch bytes of the pending event vectors, which the capacity
    /// recompute cannot read in O(1).
    extra_scratch_bytes: u64,
    event_scratch_bytes: u64,
    /// Backing arrays of the per-key gap lookup lists.
    gap_index_bytes: u64,
    /// Nested vectors and atom text in `merged_gap_reasons`.
    gap_reason_bytes: u64,
    /// Heap backing for labels owned by the live scope frames.
    scope_label_bytes: u64,
    /// One file lowering's shared accumulator; `None` when the budget carries
    /// no execution memory (parse-time and test producers).
    lowering_memory:
        Option<std::sync::Arc<std::sync::Mutex<crate::analyzer::semantic::LoweringMemory>>>,
    #[doc(hidden)]
    pub prospective_work: SemanticWork,
    traversal_work: SemanticWork,
    semantics_sealed: bool,
}

#[doc(hidden)]
pub fn resolve_abrupt_throw(
    builder: &mut ProcedureCfgBuilder,
    scope: ScopeFrameId,
    value: ValueId,
    catch_binders: &HashMap<ProgramPointId, ValueId>,
) -> Result<Option<(CompletionRoute, Option<SemanticEffect>)>, BuilderAdmissionError> {
    let Some(route) =
        builder.resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
    else {
        return Ok(None);
    };
    let effect = catch_binders
        .get(&route.destination().target())
        .copied()
        .map(|target| SemanticEffect::ValueFlow {
            kind: ValueFlowKind::Local,
            source: value,
            target,
        });
    Ok(Some((route, effect)))
}

impl ProcedureCfgBuilder {
    pub(crate) fn new(
        mut parts: ProcedureSemanticsParts,
        budget: &SemanticBudget,
    ) -> Result<Self, BuilderAdmissionError> {
        assert!(
            parts.points.is_empty()
                && parts.blocks.is_empty()
                && parts.control_edges.is_empty()
                && parts.guard_facts.is_empty(),
            "CFG builder requires construction parts without prebuilt topology"
        );
        assert!(
            parts.values.is_empty()
                && parts.allocations.is_empty()
                && parts.memory_locations.is_empty()
                && parts.captures.is_empty()
                && parts.call_sites.is_empty()
                && parts.gaps.is_empty()
                && parts.go_predeclared_builtin_assumptions.is_empty()
                && parts.statement_entries.is_empty()
                && parts.program_point_sources.is_empty()
                && parts.loop_sites.is_empty(),
            "CFG builder requires side-table rows to be allocated through the builder"
        );
        let prospective_work = initial_procedure_cfg_work(
            &parts.locator,
            parts.source_mappings.iter().map(|mapping| &mapping.locator),
            parts
                .evidence_rows
                .iter()
                .map(|evidence| evidence.sources.len()),
        )
        .conservative_add(SemanticWork {
            nested_entries: parts.source_range_holes.len(),
            ..SemanticWork::default()
        });
        budget.check_admission(prospective_work)?;
        parts.points.clear();
        let mut builder = Self {
            parts,
            points: Vec::new(),
            scopes: Vec::new(),
            #[cfg(debug_assertions)]
            scope_cleanup_actions: HashMap::default(),
            region_scopes: HashMap::default(),
            cleanup_specializations: HashMap::default(),
            cleanup_chains: CleanupChainBuilder::default(),
            cleanup_scopes: Vec::new(),
            gap_base_projections: HashMap::default(),
            gap_exit_nodes: HashSet::default(),
            gap_exit_owners: HashSet::default(),
            gaps_by_point_capability: HashMap::default(),
            merged_gap_reasons: HashMap::default(),
            lifetime_coverage: HashSet::default(),
            cleanup_plans: HashMap::default(),
            predecessors: Vec::new(),
            budget_snapshot: budget.clone(),
            scratch_memory: ConstructionReservation::tracked(
                budget.execution_memory(),
                budget.lowering_memory().cloned(),
            ),
            parts_memory: ConstructionReservation::tracked(
                budget.execution_memory(),
                budget.lowering_memory().cloned(),
            ),
            extra_scratch_bytes: 0,
            event_scratch_bytes: 0,
            gap_index_bytes: 0,
            gap_reason_bytes: 0,
            scope_label_bytes: 0,
            lowering_memory: budget.lowering_memory().cloned(),
            prospective_work,
            traversal_work: SemanticWork::default(),
            semantics_sealed: false,
        };
        // The construction parts the session was started with are already
        // retained rows of the prospective census.
        builder.grow_parts(construction_memory::parts_census_bytes(
            builder.prospective_work,
        ))?;
        Ok(builder)
    }

    /// Record a refused execution-memory reservation as the budget's stop and
    /// return the typed memory error. A refused reservation is never retried
    /// and never falls back to a cheaper path.
    fn memory_stop(&self, error: MemoryBudgetExceeded) -> BuilderAdmissionError {
        let failure = BuilderAdmissionError::Memory(error);
        // dual-write: failure
        brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
        failure
    }

    /// Grow the parts reservation by `delta` computed construction bytes.
    fn grow_parts(&mut self, delta: u64) -> Result<(), BuilderAdmissionError> {
        let delta = usize::try_from(delta).unwrap_or(usize::MAX);
        if delta == 0 {
            return Ok(());
        }
        self.parts_memory
            .reserve(delta)
            .map_err(|error| self.memory_stop(error))?;
        Ok(())
    }

    /// Grow the scratch reservation to the builder's current scratch
    /// footprint, computed from each scratch collection's actual capacity
    /// plus the counted event-vector bytes. Never shrinks mid-build: the
    /// reservation tracks the builder's high-water scratch, and
    /// `finish_with_work` releases it.
    fn reconcile_scratch(&mut self) -> Result<(), BuilderAdmissionError> {
        self.reserve_scratch_target(self.scratch_live_bytes())
    }

    fn reserve_scratch_target(&mut self, actual: u64) -> Result<(), BuilderAdmissionError> {
        let held = self.scratch_memory.bytes() as u64;
        if actual <= held {
            return Ok(());
        }
        let delta = usize::try_from(actual - held).unwrap_or(usize::MAX);
        self.scratch_memory
            .reserve(delta)
            .map_err(|error| self.memory_stop(error))?;
        Ok(())
    }

    /// Live scratch bytes, O(1) per collection: every top-level scratch
    /// vector and map is charged at its actual capacity unless its growth is
    /// already included in `extra_scratch_bytes`.
    fn scratch_live_bytes(&self) -> u64 {
        let bytes = construction_memory::capacity_bytes(
            std::mem::size_of::<PendingPoint>(),
            self.points.capacity(),
        ) + construction_memory::capacity_bytes(
            std::mem::size_of::<ScopeFrame>(),
            self.scopes.capacity(),
        ) + construction_memory::capacity_bytes(
            std::mem::size_of::<PendingCleanupScope>(),
            self.cleanup_scopes.capacity(),
        ) + construction_memory::capacity_bytes(
            std::mem::size_of::<(u32, Option<(ProgramPointId, ControlEdgeKind)>)>(),
            self.predecessors.capacity(),
        ) + construction_memory::hash_capacity_bytes(
            std::mem::size_of::<(CleanupRegionId, ScopeFrameId)>(),
            self.region_scopes.capacity(),
        ) + construction_memory::hash_capacity_bytes(
            std::mem::size_of::<(CleanupKey, ProgramPointId)>(),
            self.cleanup_specializations.capacity(),
        ) + construction_memory::hash_capacity_bytes(
            std::mem::size_of::<(
                (
                    ProgramPointId,
                    crate::analyzer::semantic::SemanticCapability,
                ),
                Vec<usize>,
            )>(),
            self.gaps_by_point_capability.capacity(),
        ) + construction_memory::hash_capacity_bytes(
            std::mem::size_of::<(
                crate::analyzer::semantic::SemanticGapId,
                Vec<std::sync::Arc<str>>,
            )>(),
            self.merged_gap_reasons.capacity(),
        ) + construction_memory::hash_capacity_bytes(
            std::mem::size_of::<(CleanupPlanKey, ProgramPointId)>(),
            self.cleanup_plans.capacity(),
        );
        bytes
            .saturating_add(self.extra_scratch_bytes)
            .saturating_add(self.event_scratch_bytes)
            .saturating_add(self.gap_index_bytes)
            .saturating_add(self.gap_reason_bytes)
            .saturating_add(self.scope_label_bytes)
    }

    /// Charge scratch bytes for `count` pending event-vector elements.
    fn grow_event_scratch(&mut self, count: usize) -> Result<(), BuilderAdmissionError> {
        self.event_scratch_bytes = self
            .event_scratch_bytes
            .saturating_add(construction_memory::event_element_bytes(count));
        self.reconcile_scratch()
    }

    /// Grow the scratch reservation by an exact computed delta, for scratch
    /// growth the capacity recompute cannot see before it is allocated.
    fn grow_scratch_bytes(&mut self, bytes: u64) -> Result<(), BuilderAdmissionError> {
        let target = self.scratch_live_bytes().saturating_add(bytes);
        self.reserve_scratch_target(target)?;
        self.extra_scratch_bytes = self.extra_scratch_bytes.saturating_add(bytes);
        Ok(())
    }

    fn reserve_cleanup_finalization(
        &mut self,
    ) -> Result<ConstructionReservation, BuilderAdmissionError> {
        let (parts, temporary) = self.cleanup_chains.membership_build_bytes();
        self.grow_parts(parts as u64)?;
        let mut scratch = ConstructionReservation::tracked(
            self.budget_snapshot.execution_memory(),
            self.lowering_memory.clone(),
        );
        scratch
            .reserve(temporary)
            .map_err(|error| self.memory_stop(error))?;
        Ok(scratch)
    }

    fn record_cleanup_census(&mut self) -> Result<(), BuilderAdmissionError> {
        let cleanup_census = SemanticWork {
            nested_entries: self
                .cleanup_chains
                .node_count()
                .saturating_add(self.cleanup_chains.projection_entries()),
            ..SemanticWork::default()
        };
        // Node and projection storage was admitted before interning. Preserve
        // the existing row check and telemetry here without reserving the
        // same bytes for a second time at finalization.
        let candidate = self
            .prospective_work
            .checked_add(cleanup_census)
            .unwrap_or(SemanticWork::uniform(usize::MAX));
        self.budget_snapshot.check_admission(candidate)?;
        self.reconcile_scratch()?;
        self.prospective_work = candidate;
        Ok(())
    }

    #[doc(hidden)]
    pub const fn prospective_work(&self) -> SemanticWork {
        self.prospective_work
    }

    /// Record a cleanup construction operation as work. Traversal and visits to
    /// existing chain rows never refuse; callers admit the rows they retain.
    #[doc(hidden)]
    pub fn note_cleanup_construction_step(&mut self) {
        self.cleanup_chains.note_construction_step();
    }

    /// Record one adapter-owned traversal step that is not otherwise
    /// represented by a retained CFG row.
    #[doc(hidden)]
    pub fn descend_nested_entry(&mut self) {
        let candidate = self.traversal_work.conservative_add(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });

        self.traversal_work = candidate;
        self.budget_snapshot.note_lowering_work(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        });
    }

    /// Admit the fresh procedure's provenance before allocating its rows.
    pub(crate) fn initialize_provenance(
        &mut self,
        locator: &SemanticLocator,
        source_locator: Option<SemanticLocator>,
        source: SourceMappingId,
        evidence: EvidenceId,
    ) -> Result<(usize, usize), BuilderAdmissionError> {
        assert!(self.parts.source_mappings.is_empty() && self.parts.evidence_rows.is_empty());
        let count = 1 + usize::from(source_locator.is_some());
        let mut work = SemanticWork {
            source_mappings: count,
            evidence: count,
            nested_entries: count,
            ..SemanticWork::default()
        }
        .conservative_add(locator_work(locator, 1));
        if let Some(locator) = &source_locator {
            work = work.conservative_add(locator_work(locator, 1));
        }
        self.reserve(work)?;
        self.parts.source_mappings.push(SourceMapping {
            id: source,
            locator: locator.clone(),
            kind: SourceMappingKind::Exact,
            ast_identity: None,
        });
        self.parts.evidence_rows.push(Evidence {
            id: evidence,
            proof: ProofStatus::Proven,
            completeness: EvidenceCompleteness::Complete,
            sources: Box::new([source]),
        });
        if let Some(locator) = source_locator {
            let source = SourceMappingId::new(1);
            self.parts.full_execution_region = Some(source);
            self.parts.source_mappings.push(SourceMapping {
                id: source,
                locator,
                kind: SourceMappingKind::Exact,
                ast_identity: None,
            });
            self.parts.evidence_rows.push(Evidence {
                id: EvidenceId::new(1),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: Box::new([source]),
            });
        }
        Ok((count, count))
    }

    pub(crate) fn add_source_mapping(
        &mut self,
        mapping: SourceMapping,
    ) -> Result<SourceMappingId, BuilderAdmissionError> {
        let id = SourceMappingId::try_from_index(self.parts.source_mappings.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("source-mapping"))?;
        assert_eq!(mapping.id, id, "source mappings must use dense builder IDs");
        self.reserve(SemanticWork::conservative_add(
            SemanticWork {
                source_mappings: 1,
                ..SemanticWork::default()
            },
            locator_work(&mapping.locator, 1),
        ))?;
        self.parts.source_mappings.push(mapping);
        Ok(id)
    }

    /// Read the control graph before final block derivation.
    #[doc(hidden)]
    pub fn control_graph(&self) -> crate::analyzer::semantic::cfg_algorithms::DenseUsizeGraph {
        crate::analyzer::semantic::cfg_algorithms::DenseUsizeGraph::new(
            self.points.len(),
            self.parts
                .control_edges
                .iter()
                .map(|edge| (edge.source_point.index(), edge.target_point.index())),
        )
    }

    /// Borrow the complete pending IR for shared initialization proofs.
    pub fn binding_initialization_ir<'a>(
        &'a self,
        entry: ProgramPointId,
        moves: &'a [crate::analyzer::semantic::MoveOutFact],
        declarations: &'a [(ProgramPointId, ValueId)],
    ) -> impl crate::analyzer::semantic::binding_initialization::BindingInitializationIr + 'a {
        struct PendingIr<'a> {
            builder: &'a ProcedureCfgBuilder,
            entry: ProgramPointId,
            moves: &'a [crate::analyzer::semantic::MoveOutFact],
            declarations: &'a [(ProgramPointId, ValueId)],
        }
        impl crate::analyzer::semantic::binding_initialization::BindingInitializationIr for PendingIr<'_> {
            fn entry_point(&self) -> ProgramPointId {
                self.entry
            }
            fn point_count(&self) -> usize {
                self.builder.points.len()
            }
            fn values(&self) -> &[SemanticValue] {
                &self.builder.parts.values
            }
            fn events_at(&self, point: ProgramPointId) -> &[SemanticEvent] {
                &self.builder.points[point.index()].events
            }
            fn move_outs(&self) -> &[crate::analyzer::semantic::MoveOutFact] {
                self.moves
            }
            fn uninitialized_declarations(&self) -> &[(ProgramPointId, ValueId)] {
                self.declarations
            }
        }
        PendingIr {
            builder: self,
            entry,
            moves,
            declarations,
        }
    }

    /// Pending allocation facts used to recognize fresh initializer storage.
    pub fn allocations(&self) -> &[AllocationSite] {
        &self.parts.allocations
    }

    /// Borrow one pending structured memory location for root attribution.
    pub fn memory_location(&self, id: MemoryLocationId) -> &MemoryLocation {
        &self.parts.memory_locations[id.index()]
    }

    pub(crate) fn set_memory_location_value_copy(
        &mut self,
        id: MemoryLocationId,
        value_copy: crate::analyzer::semantic::MemoryValueCopy,
    ) {
        assert!(!self.semantics_sealed, "cannot change a sealed procedure");
        let location = &mut self.parts.memory_locations[id.index()];
        assert!(matches!(
            location.kind,
            MemoryLocationKind::LexicalCell { .. }
        ));
        assert_eq!(
            location.value_copy,
            crate::analyzer::semantic::MemoryValueCopy::Unknown
        );
        assert_ne!(
            value_copy,
            crate::analyzer::semantic::MemoryValueCopy::Unknown
        );
        location.value_copy = value_copy;
    }

    /// Event insertion position retained by a deferred obligation publisher.
    pub fn point_event_count(&self, point: ProgramPointId) -> usize {
        self.points[point.index()].events.len()
    }

    /// Restore deferred gap events to their original semantic position.
    pub fn move_last_gap_events_before(
        &mut self,
        point: ProgramPointId,
        before: usize,
        count: usize,
    ) {
        let events = &mut self.points[point.index()].events;
        assert!(before <= events.len() - count);
        assert!(
            events[events.len() - count..]
                .iter()
                .all(|event| matches!(event.effect, SemanticEffect::Gap { .. }))
        );
        events[before..].rotate_right(count);
    }

    /// Raw obligations retained so far, before final block derivation.
    pub fn gaps(&self) -> &[SemanticGap] {
        &self.parts.gaps
    }

    pub(crate) fn point_count(&self) -> usize {
        self.points.len()
    }
    pub(crate) fn events_at(&self, point: ProgramPointId) -> &[SemanticEvent] {
        &self.points[point.index()].events
    }
    pub(crate) fn control_edges(&self) -> &[ControlEdge] {
        &self.parts.control_edges
    }
    pub(crate) fn evidence(&self, id: EvidenceId) -> &Evidence {
        &self.parts.evidence_rows[id.index()]
    }
    pub(crate) fn new_tracked_reservation(&self) -> ConstructionReservation {
        ConstructionReservation::tracked(
            self.budget_snapshot.execution_memory(),
            self.lowering_memory.clone(),
        )
    }
    pub(crate) fn obligation_memory_stop(
        &self,
        error: MemoryBudgetExceeded,
    ) -> BuilderAdmissionError {
        self.memory_stop(error)
    }

    /// Values with an intrinsic identity, producer, or explicit value gap.
    /// Call only after lowering has finished scheduling the procedure.
    #[doc(hidden)]
    pub fn produced_or_gapped_values(&self) -> HashSet<ValueId> {
        use crate::analyzer::semantic::{SemanticGapSubject, SemanticValueKind};
        let mut values = HashSet::default();
        for value in &self.parts.values {
            if !matches!(
                value.kind,
                SemanticValueKind::Temporary | SemanticValueKind::Callable
            ) {
                values.insert(value.id);
            }
        }
        for call in &self.parts.call_sites {
            values.extend(call.result);
            values.extend(call.normal_results.iter().copied());
            values.extend(call.thrown);
        }
        values.extend(
            self.parts
                .allocations
                .iter()
                .map(|allocation| allocation.result),
        );
        for gap in &self.parts.gaps {
            if let SemanticGapSubject::Value(value) = gap.subject {
                values.insert(value);
            }
        }
        for point in &self.points {
            for event in &point.events {
                match event.effect {
                    SemanticEffect::Assignment { target, value } if target != value => {
                        values.insert(target);
                    }
                    SemanticEffect::ValueFlow { target, source, .. } if target != source => {
                        values.insert(target);
                    }
                    SemanticEffect::MemoryLoad { result, .. }
                    | SemanticEffect::CallableCreation { result, .. }
                    | SemanticEffect::CallableReference { result, .. } => {
                        values.insert(result);
                    }
                    SemanticEffect::AsyncResume {
                        result: Some(result),
                        ..
                    } => {
                        values.insert(result);
                    }
                    _ => {}
                }
            }
        }
        values
    }

    /// Find values depending on an unproduced temporary through value copies.
    #[doc(hidden)]
    pub fn values_depending_on_unproduced(
        &self,
        entry: ProgramPointId,
    ) -> (HashSet<ValueId>, Vec<bool>) {
        use crate::analyzer::semantic::SemanticValueKind;
        let mut outgoing = vec![Vec::new(); self.points.len()];
        for edge in &self.parts.control_edges {
            outgoing[edge.source_point.index()].push(edge.target_point.index());
        }
        let mut reachable = vec![false; self.points.len()];
        let mut work = vec![entry.index()];
        reachable[entry.index()] = true;
        while let Some(point) = work.pop() {
            for &next in &outgoing[point] {
                if !reachable[next] {
                    reachable[next] = true;
                    work.push(next);
                }
            }
        }
        let defined = self.produced_or_gapped_values();
        let mut dependents: HashMap<ValueId, Vec<ValueId>> = HashMap::default();
        for (point, is_reachable) in self.points.iter().zip(&reachable) {
            if !is_reachable {
                continue;
            }
            for event in &point.events {
                match event.effect {
                    SemanticEffect::Assignment { target, value }
                        if target != value
                            && !self.parts.values[target.index()].kind.is_binding() =>
                    {
                        dependents.entry(value).or_default().push(target);
                    }
                    SemanticEffect::ValueFlow { source, target, .. }
                        if source != target
                            && !self.parts.values[target.index()].kind.is_binding() =>
                    {
                        dependents.entry(source).or_default().push(target);
                    }
                    _ => {}
                }
            }
        }
        let mut missing: HashSet<ValueId> = self
            .parts
            .values
            .iter()
            .filter(|value| {
                matches!(
                    value.kind,
                    SemanticValueKind::Temporary | SemanticValueKind::Callable
                ) && !defined.contains(&value.id)
            })
            .map(|value| value.id)
            .collect();
        let mut stack: Vec<ValueId> = missing.iter().copied().collect();
        while let Some(value) = stack.pop() {
            if let Some(targets) = dependents.get(&value) {
                for &target in targets {
                    if missing.insert(target) {
                        stack.push(target);
                    }
                }
            }
        }
        (missing, reachable)
    }

    /// Index writes in one pass over the pending graph.
    #[doc(hidden)]
    pub fn assignment_points_by_value(
        &self,
    ) -> impl Iterator<Item = (crate::analyzer::semantic::ValueId, ProgramPointId)> + '_ {
        self.assignment_points_since(ProgramPointId::new(0))
    }

    /// Writes emitted in a newly constructed region, without rescanning the
    /// earlier graph for each source binding.
    #[doc(hidden)]
    pub fn assignment_points_since(
        &self,
        first: ProgramPointId,
    ) -> impl Iterator<Item = (crate::analyzer::semantic::ValueId, ProgramPointId)> + '_ {
        self.points[first.index()..]
            .iter()
            .enumerate()
            .flat_map(move |(index, point)| {
                let point_id = ProgramPointId::try_from_index(first.index() + index)
                    .expect("builder points use dense IDs");
                point
                    .events
                    .iter()
                    .filter_map(move |event| match event.effect {
                        SemanticEffect::Assignment { target, .. }
                        | SemanticEffect::ValueFlow { target, .. } => Some((target, point_id)),
                        _ => None,
                    })
            })
    }

    /// Whether a scoped fact already has a gap obligation.
    #[doc(hidden)]
    pub fn has_gap(
        &mut self,
        point: ProgramPointId,
        subject: crate::analyzer::semantic::SemanticGapSubject,
        capability: crate::analyzer::semantic::SemanticCapability,
    ) -> Result<bool, BuilderAdmissionError> {
        use crate::analyzer::semantic::SemanticGapSubject;
        let gaps = self.gaps_by_point_capability.get(&(point, capability));
        if gaps.is_some_and(|indices| {
            indices
                .iter()
                .any(|&index| self.parts.gaps[index].subject == subject)
        }) {
            return Ok(true);
        }
        let SemanticGapSubject::Value(owner) = subject else {
            return Ok(false);
        };
        let Some(indices) = gaps else {
            return Ok(false);
        };
        if !indices.iter().any(|&index| {
            matches!(
                self.parts.gaps[index].subject,
                SemanticGapSubject::CleanupOwners(_)
            )
        }) {
            return Ok(false);
        }
        let membership_work = self.cleanup_chains.pending_membership_entries();
        if membership_work != 0 {
            let candidate = self
                .prospective_work
                .checked_add(SemanticWork {
                    nested_entries: membership_work,
                    ..SemanticWork::default()
                })
                .unwrap_or(SemanticWork::uniform(usize::MAX));
            self.budget_snapshot.check_admission(candidate)?;
            let (arrays, scratch) = self.cleanup_chains.membership_build_bytes();
            // This early membership is builder-local, even though the final
            // arena later builds its own retained membership arrays.
            self.grow_scratch_bytes(arrays.saturating_add(scratch) as u64)?;
            self.prospective_work = candidate;
        }
        // Reserving borrows the builder mutably, so the key is read again.
        Ok(self.gaps_by_point_capability[&(point, capability)]
            .iter()
            .any(|&index| match self.parts.gaps[index].subject {
                SemanticGapSubject::CleanupOwners(segment) => {
                    self.cleanup_chains.contains_owner(segment, owner)
                }
                _ => false,
            }))
    }

    #[doc(hidden)]
    pub fn source_mapping(&self, id: SourceMappingId) -> &SourceMapping {
        self.parts
            .source_mappings
            .get(id.index())
            .expect("a point's registered source mapping exists")
    }

    #[doc(hidden)]
    pub fn value_source_mapping(&self, id: ValueId) -> &SourceMapping {
        let value = self
            .parts
            .values
            .get(id.index())
            .expect("a registered builder value exists");
        self.source_mapping(value.source)
    }

    /// The source mapping and evidence one registered value was created with.
    #[doc(hidden)]
    pub fn value_provenance(&self, id: ValueId) -> (SourceMappingId, EvidenceId) {
        let value = self
            .parts
            .values
            .get(id.index())
            .expect("a registered builder value exists");
        (value.source, value.evidence)
    }

    pub(crate) fn add_loop_site(&mut self, site: LoopSite) -> Result<(), BuilderAdmissionError> {
        assert!(
            site.header.index() < self.points.len() && site.body.index() < self.points.len(),
            "loop site points exist"
        );
        assert!(
            site.source.index() < self.parts.source_mappings.len(),
            "loop site source exists"
        );
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts.loop_sites.push(site);
        Ok(())
    }

    pub(crate) fn add_statement_entry(
        &mut self,
        site: StatementEntrySite,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(
            site.point.index() < self.points.len(),
            "statement entry point exists"
        );
        assert!(
            site.source.index() < self.parts.source_mappings.len(),
            "statement entry source exists"
        );
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts.statement_entries.push(site);
        Ok(())
    }

    pub(crate) fn add_program_point_source(
        &mut self,
        site: ProgramPointSourceSite,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(
            site.point.index() < self.points.len(),
            "source point exists"
        );
        assert!(
            self.source_mapping(site.source).ast_identity.is_some(),
            "a point source requires its producer's structural identity"
        );
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts.program_point_sources.push(site);
        Ok(())
    }

    pub(crate) fn add_evidence(
        &mut self,
        evidence: Evidence,
    ) -> Result<EvidenceId, BuilderAdmissionError> {
        let id = EvidenceId::try_from_index(self.parts.evidence_rows.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("evidence"))?;
        assert_eq!(evidence.id, id, "evidence rows must use dense builder IDs");
        self.reserve(SemanticWork {
            evidence: 1,
            nested_entries: evidence.sources.len(),
            ..SemanticWork::default()
        })?;
        self.parts.evidence_rows.push(evidence);
        Ok(id)
    }

    /// Capabilities whose Unknown and Unsupported gaps are interchangeable
    /// downstream. Adding a member requires its own downstream-equivalence argument.
    const MERGE_SAFE_GAP_CAPABILITIES: &[crate::analyzer::semantic::SemanticCapability] = &[
        // StaticMemory has the same default Memory impacts for either kind
        // (semantic-api ir/model.rs:2413-2417 and :2482-2486), and the
        // value-flow aggregate already selects Unsupported over Unknown
        // (semantic workspace_oracle/value_flow.rs:419-431).
        crate::analyzer::semantic::SemanticCapability::StaticMemory,
    ];

    /// Whether two non-identical records can share one row without changing
    /// any downstream answer. This predicate is deliberately language-free.
    fn gaps_can_merge(recorded: &SemanticGap, incoming: &SemanticGap) -> bool {
        use crate::analyzer::semantic::{
            CallTargetDispatch, SemanticGapDischarge, SemanticGapImpacts, SemanticGapKind,
            SemanticGapSubject,
        };
        recorded.point == incoming.point
            && recorded.subject == SemanticGapSubject::Point
            && incoming.subject == SemanticGapSubject::Point
            && recorded.capability == incoming.capability
            && Self::MERGE_SAFE_GAP_CAPABILITIES.contains(&recorded.capability)
            && matches!(
                (recorded.kind, incoming.kind),
                (
                    SemanticGapKind::Unknown | SemanticGapKind::Unsupported,
                    SemanticGapKind::Unknown | SemanticGapKind::Unsupported,
                )
            )
            && recorded.impacts
                == SemanticGapImpacts::for_gap(recorded.capability, recorded.subject)
            && incoming.impacts == recorded.impacts
            && recorded.budget.is_none()
            && incoming.budget.is_none()
            && recorded.discharge == SemanticGapDischarge::None
            && incoming.discharge == SemanticGapDischarge::None
            && recorded.dispatch == CallTargetDispatch::Unspecified
            && incoming.dispatch == CallTargetDispatch::Unspecified
            && recorded.source == incoming.source
            && recorded.evidence == incoming.evidence
    }

    fn reason_allocation_bytes(atoms: &[std::sync::Arc<str>], capacity: usize) -> u64 {
        construction_memory::capacity_bytes(std::mem::size_of::<std::sync::Arc<str>>(), capacity)
            .saturating_add(atoms.iter().map(|atom| atom.len() as u64).sum::<u64>())
    }

    /// Resolve an identical record to its first row, or merge a scoped,
    /// downstream-equivalent second record into that row. Any other second
    /// record is left for IR validation to reject as a duplicate scoped fact.
    pub(crate) fn recorded_gap(
        &mut self,
        gap: &SemanticGap,
    ) -> Result<Option<crate::analyzer::semantic::SemanticGapId>, BuilderAdmissionError> {
        // Destructured so that a new field must be compared here.
        let SemanticGap {
            id: _,
            point,
            subject,
            capability,
            impacts,
            kind,
            budget,
            discharge,
            dispatch,
            detail,
            source,
            evidence,
        } = gap;
        let Some(index) = self
            .gaps_by_point_capability
            .get(&(*point, *capability))
            .and_then(|rows| {
                rows.iter()
                    .copied()
                    .find(|&index| self.parts.gaps[index].subject == *subject)
            })
        else {
            return Ok(None);
        };
        let recorded = &self.parts.gaps[index];
        if recorded.impacts == *impacts
            && recorded.kind == *kind
            && recorded.budget == *budget
            && recorded.discharge == *discharge
            && recorded.dispatch == *dispatch
            && recorded.detail == *detail
            && recorded.source == *source
            && recorded.evidence == *evidence
        {
            return Ok(Some(recorded.id));
        }
        if !Self::gaps_can_merge(recorded, gap) {
            return Ok(None);
        }

        let id = recorded.id;
        let merged_kind = if recorded.kind
            == crate::analyzer::semantic::SemanticGapKind::Unsupported
            || gap.kind == crate::analyzer::semantic::SemanticGapKind::Unsupported
        {
            crate::analyzer::semantic::SemanticGapKind::Unsupported
        } else {
            crate::analyzer::semantic::SemanticGapKind::Unknown
        };
        // A reason this row already carries adds no text. Report it again
        // without admitting or allocating anything, upgrading the kind in place.
        let already_recorded = match self.merged_gap_reasons.get(&id) {
            Some(atoms) => atoms.contains(&gap.detail),
            None => recorded.detail == gap.detail,
        };
        if already_recorded {
            self.parts.gaps[index].kind = merged_kind;
            return Ok(Some(id));
        }
        let previous_atoms = self.merged_gap_reasons.get(&id);
        let count = previous_atoms.map_or(1, Vec::len).saturating_add(1);
        let atom_bytes = previous_atoms
            .map_or(recorded.detail.len() as u64, |atoms| {
                atoms
                    .iter()
                    .fold(0_u64, |sum, atom| sum.saturating_add(atom.len() as u64))
            })
            .saturating_add(gap.detail.len() as u64);
        let joined_bytes =
            atom_bytes.saturating_add((count.saturating_sub(1) as u64).saturating_mul(2));
        let entry_is_new = previous_atoms.is_none();
        // The old reasons remain live while the candidate vector, joined String,
        // and its Arc copy coexist. Admit that peak before making any of them.
        let target = self
            .scratch_live_bytes()
            .saturating_add(construction_memory::hash_growth_bytes(
                std::mem::size_of::<(
                    crate::analyzer::semantic::SemanticGapId,
                    Vec<std::sync::Arc<str>>,
                )>(),
                self.merged_gap_reasons.len(),
                self.merged_gap_reasons.capacity(),
                usize::from(entry_is_new),
            ))
            .saturating_add(construction_memory::capacity_bytes(
                std::mem::size_of::<std::sync::Arc<str>>(),
                count,
            ))
            .saturating_add(atom_bytes)
            .saturating_add(joined_bytes.saturating_mul(2));
        self.reserve_scratch_target(target)?;
        let recorded = &self.parts.gaps[index];
        let mut atoms = Vec::with_capacity(count);
        if let Some(previous) = self.merged_gap_reasons.get(&id) {
            atoms.extend(previous.iter().cloned());
        } else {
            atoms.push(recorded.detail.clone());
        }
        atoms.push(gap.detail.clone());
        atoms.sort_unstable();
        atoms.dedup();
        let merged_detail = atoms.join("; ");
        let detail_growth = merged_detail.len().saturating_sub(recorded.detail.len());
        let previous_reason_bytes = self.merged_gap_reasons.get(&id).map_or(0, |atoms| {
            Self::reason_allocation_bytes(atoms, atoms.capacity())
        });
        let next_reason_bytes = Self::reason_allocation_bytes(&atoms, atoms.capacity());
        self.reserve(SemanticWork {
            owned_text_bytes: detail_growth,
            ..SemanticWork::default()
        })?;
        self.merged_gap_reasons.insert(id, atoms);
        self.gap_reason_bytes = self
            .gap_reason_bytes
            .saturating_sub(previous_reason_bytes)
            .saturating_add(next_reason_bytes);
        let recorded = &mut self.parts.gaps[index];
        recorded.kind = merged_kind;
        recorded.detail = std::sync::Arc::from(merged_detail);
        Ok(Some(id))
    }

    pub(crate) fn add_gap(
        &mut self,
        gap: SemanticGap,
    ) -> Result<crate::analyzer::semantic::SemanticGapId, BuilderAdmissionError> {
        let id = crate::analyzer::semantic::SemanticGapId::try_from_index(self.parts.gaps.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("gap"))?;
        assert_eq!(gap.id, id, "gaps must use dense builder IDs");
        self.reserve(SemanticWork {
            gaps: 1,
            owned_text_bytes: gap.detail.len(),
            ..SemanticWork::default()
        })?;
        let key = (gap.point, gap.capability);
        let (len, capacity) = self
            .gaps_by_point_capability
            .get(&key)
            .map_or((0, 0), |rows| (rows.len(), rows.capacity()));
        let target = self
            .scratch_live_bytes()
            .saturating_add(construction_memory::hash_growth_bytes(
                std::mem::size_of::<(
                    (
                        ProgramPointId,
                        crate::analyzer::semantic::SemanticCapability,
                    ),
                    Vec<usize>,
                )>(),
                self.gaps_by_point_capability.len(),
                self.gaps_by_point_capability.capacity(),
                usize::from(!self.gaps_by_point_capability.contains_key(&key)),
            ))
            .saturating_add(construction_memory::vector_growth_bytes(
                std::mem::size_of::<usize>(),
                len,
                capacity,
            ));
        self.reserve_scratch_target(target)?;
        self.parts.gaps.push(gap);
        let rows = self.gaps_by_point_capability.entry(key).or_default();
        rows.push(id.index());
        self.gap_index_bytes = self
            .gap_index_bytes
            .saturating_sub(construction_memory::capacity_bytes(
                std::mem::size_of::<usize>(),
                capacity,
            ))
            .saturating_add(construction_memory::capacity_bytes(
                std::mem::size_of::<usize>(),
                rows.capacity(),
            ));
        Ok(id)
    }

    pub(crate) fn add_value(
        &mut self,
        value: SemanticValue,
    ) -> Result<crate::analyzer::semantic::ValueId, BuilderAdmissionError> {
        let id = crate::analyzer::semantic::ValueId::try_from_index(self.parts.values.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("value"))?;
        assert_eq!(value.id, id, "values must use dense builder IDs");
        let owned_text_bytes = match &value.kind {
            crate::analyzer::semantic::SemanticValueKind::LanguageDefined(text)
            | crate::analyzer::semantic::SemanticValueKind::ConstantString(text) => text.len(),
            crate::analyzer::semantic::SemanticValueKind::Parameter {
                multiplicity, name, ..
            } => name
                .as_deref()
                .map_or(0, str::len)
                .saturating_add(match multiplicity {
                    crate::analyzer::semantic::FormalMultiplicity::Rest(
                        crate::analyzer::semantic::ArgumentDomain::LanguageDefined(name),
                    ) => name.len(),
                    crate::analyzer::semantic::FormalMultiplicity::One
                    | crate::analyzer::semantic::FormalMultiplicity::Rest(
                        crate::analyzer::semantic::ArgumentDomain::Positional
                        | crate::analyzer::semantic::ArgumentDomain::Keyword
                        | crate::analyzer::semantic::ArgumentDomain::PositionalOrKeyword,
                    ) => 0,
                }),
            _ => 0,
        };
        self.reserve(SemanticWork {
            values: 1,
            owned_text_bytes,
            ..SemanticWork::default()
        })?;
        self.parts.values.push(value);
        Ok(id)
    }

    pub(crate) fn record_actual_borrow(
        &mut self,
        id: ValueId,
        borrow: crate::analyzer::semantic::ActualBorrowKind,
    ) -> bool {
        let Some(value) = self.parts.values.get_mut(id.index()) else {
            return false;
        };
        if value.kind != crate::analyzer::semantic::SemanticValueKind::Address {
            return false;
        }
        value.actual_borrow = borrow;
        true
    }

    pub(crate) fn add_allocation(
        &mut self,
        allocation: AllocationSite,
    ) -> Result<AllocationId, BuilderAdmissionError> {
        let id = AllocationId::try_from_index(self.parts.allocations.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("allocation"))?;
        assert_eq!(allocation.id, id, "allocations must use dense builder IDs");
        let owned_text_bytes = match &allocation.kind {
            AllocationKind::LanguageDefined(name) => name.len(),
            AllocationKind::Object
            | AllocationKind::Array
            | AllocationKind::Slice
            | AllocationKind::Callable
            | AllocationKind::ClosureEnvironment
            | AllocationKind::SharedCell => 0,
        };
        self.reserve(SemanticWork {
            allocations: 1,
            owned_text_bytes,
            ..SemanticWork::default()
        })?;
        self.parts.allocations.push(allocation);
        Ok(id)
    }

    pub(crate) fn add_memory_location(
        &mut self,
        location: MemoryLocation,
    ) -> Result<MemoryLocationId, BuilderAdmissionError> {
        let id = MemoryLocationId::try_from_index(self.parts.memory_locations.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("memory-location"))?;
        assert_eq!(
            location.id, id,
            "memory locations must use dense builder IDs"
        );
        let work = match &location.kind {
            MemoryLocationKind::Field { member, .. } | MemoryLocationKind::Static { member } => {
                locator_work(member, 1)
            }
            MemoryLocationKind::Property { key, .. } => SemanticWork {
                owned_text_bytes: key.len(),
                ..SemanticWork::default()
            },
            MemoryLocationKind::Index { .. }
            | MemoryLocationKind::Dereference { .. }
            | MemoryLocationKind::LexicalCell { .. }
            | MemoryLocationKind::Capture { .. } => SemanticWork::default(),
        };
        self.reserve(SemanticWork::conservative_add(
            SemanticWork {
                memory_locations: 1,
                ..SemanticWork::default()
            },
            work,
        ))?;
        self.parts.memory_locations.push(location);
        Ok(id)
    }

    pub(crate) fn add_capture(
        &mut self,
        capture: CaptureBinding,
    ) -> Result<CaptureId, BuilderAdmissionError> {
        let id = CaptureId::try_from_index(self.parts.captures.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("capture"))?;
        assert_eq!(capture.id, id, "captures must use dense builder IDs");
        let owned_text_bytes = match &capture.mode {
            CaptureMode::LanguageDefined(name) => name.len(),
            CaptureMode::Value
            | CaptureMode::Move
            | CaptureMode::SharedCell
            | CaptureMode::MutableCell
            | CaptureMode::Receiver
            | CaptureMode::Unknown => 0,
        };
        self.reserve(SemanticWork {
            captures: 1,
            owned_text_bytes,
            ..SemanticWork::default()
        })?;
        self.parts.captures.push(capture);
        Ok(id)
    }

    pub(crate) fn certify_indexed_write(
        &mut self,
        location: crate::analyzer::semantic::MemoryLocationId,
        allocation: crate::analyzer::semantic::AllocationId,
        index: u32,
    ) -> Result<(), crate::analyzer::semantic::lowering::ProcedureLoweringError> {
        use crate::analyzer::semantic::lowering::ProcedureLoweringError;
        let location_row = self
            .parts
            .memory_locations
            .get(location.index())
            .ok_or_else(|| {
                ProcedureLoweringError::Invalid("missing indexed write location".into())
            })?;
        let allocation_row = self
            .parts
            .allocations
            .get(allocation.index())
            .ok_or_else(|| {
                ProcedureLoweringError::Invalid("missing indexed write allocation".into())
            })?;
        let cert = crate::analyzer::semantic::CertifiedIndexedWrite::try_new(
            location_row,
            allocation_row,
            index,
        )
        .map_err(|reason| ProcedureLoweringError::Invalid(reason.into()))?;
        if self
            .parts
            .certified_indexed_writes()
            .binary_search_by_key(&location, |row| row.location())
            .is_ok()
        {
            return Err(ProcedureLoweringError::Invalid(
                "duplicate indexed write certificate".into(),
            ));
        }
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts
            .insert_certified_indexed_write(cert)
            .map_err(|reason| ProcedureLoweringError::Invalid(reason.into()))?;
        Ok(())
    }

    pub(crate) fn certify_call_site(
        &mut self,
        id: crate::analyzer::semantic::CallSiteId,
        form: crate::analyzer::semantic::ClosedCallTransferForm,
        allocation: crate::analyzer::semantic::AllocationId,
        builtin: crate::analyzer::semantic::ClosedCallBuiltin,
    ) -> Result<(), crate::analyzer::semantic::lowering::ProcedureLoweringError> {
        use crate::analyzer::semantic::lowering::ProcedureLoweringError;
        let invalid = |reason: &'static str| ProcedureLoweringError::Invalid(reason.into());
        let call = self
            .parts
            .call_sites
            .get(id.index())
            .filter(|call| call.id == id)
            .ok_or_else(|| invalid("missing call"))?;
        let certificate =
            crate::analyzer::semantic::ClosedCallTransfer::try_new(form, allocation, builtin, call)
                .map_err(invalid)?;
        // A certified call retains one sparse metadata row, charged like an
        // indexed-write certificate so lowering and hydration share a limit.
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts
            .insert_certified_call(id, certificate)
            .map_err(invalid)?;
        Ok(())
    }

    pub(crate) fn add_call_site(
        &mut self,
        call_site: SemanticCallSite,
    ) -> Result<crate::analyzer::semantic::CallSiteId, BuilderAdmissionError> {
        let id = crate::analyzer::semantic::CallSiteId::try_from_index(self.parts.call_sites.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("call-site"))?;
        assert_eq!(call_site.id, id, "call sites must use dense builder IDs");
        let owned_text_bytes = call_site
            .arguments
            .iter()
            .map(|argument| {
                argument
                    .keyword
                    .as_deref()
                    .map_or(0, str::len)
                    .saturating_add(match argument.expansion.domain() {
                        Some(crate::analyzer::semantic::ArgumentDomain::LanguageDefined(name)) => {
                            name.len()
                        }
                        Some(
                            crate::analyzer::semantic::ArgumentDomain::Positional
                            | crate::analyzer::semantic::ArgumentDomain::Keyword
                            | crate::analyzer::semantic::ArgumentDomain::PositionalOrKeyword,
                        )
                        | None => 0,
                    })
            })
            .fold(0usize, usize::saturating_add);
        let mut work = SemanticWork {
            call_sites: 1,
            nested_entries: call_site.arguments.len(),
            owned_text_bytes,
            ..SemanticWork::default()
        };
        if let Some(selection) = &call_site.member_selection {
            work.nested_entries = work.nested_entries.saturating_add(1);
            work.owned_text_bytes = work.owned_text_bytes.saturating_add(selection.member.len());
            if let Some(crate::analyzer::semantic::SemanticPlace::LocalBinding(locator)) =
                &selection.receiver_place
            {
                work = work.conservative_add(locator_work(locator, 1));
            }
        }
        self.reserve(work)?;
        self.parts.call_sites.push(call_site);
        Ok(id)
    }

    /// Record the written receiver type of a method call. The call site must
    /// already be published, and facts arrive in increasing call-site order.
    #[doc(hidden)]
    pub fn add_call_receiver_type_fact(
        &mut self,
        fact: CallReceiverTypeFact,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(
            fact.call_site.index() < self.parts.call_sites.len(),
            "receiver type fact must follow its published call site"
        );
        debug_assert!(
            self.parts
                .receiver_type_facts
                .last()
                .is_none_or(|previous| previous.call_site < fact.call_site),
            "receiver type facts must be in strictly increasing call-site order"
        );
        let owned_text_bytes = fact
            .receiver_type
            .iter()
            .map(|segment| segment.len())
            .fold(fact.member.len(), usize::saturating_add);
        self.reserve(SemanticWork {
            nested_entries: fact.receiver_type.len(),
            owned_text_bytes,
            ..SemanticWork::default()
        })?;
        self.parts.receiver_type_facts.push(fact);
        Ok(())
    }

    /// Retain an inert syntax projection for selected declaration admission.
    #[doc(hidden)]
    pub fn next_guarded_pattern_projection_ordinal(&self) -> Result<u32, BuilderAdmissionError> {
        u32::try_from(self.parts.guarded_pattern_projections.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("guarded projection"))
    }

    /// Retain an inert syntax projection for selected declaration admission.
    #[doc(hidden)]
    pub fn add_guarded_pattern_projection(
        &mut self,
        candidate: crate::analyzer::semantic::GuardedPatternProjection,
    ) -> Result<(), BuilderAdmissionError> {
        assert_eq!(
            candidate.ordinal as usize,
            self.parts.guarded_pattern_projections.len(),
            "guarded projection ordinals must be dense"
        );
        let owned_text_bytes = candidate
            .path
            .iter()
            .map(|step| match step {
                crate::analyzer::semantic::PatternProjectionStep::Tuple(_)
                | crate::analyzer::semantic::PatternProjectionStep::Element => 0,
                crate::analyzer::semantic::PatternProjectionStep::Named(name) => name.len(),
                crate::analyzer::semantic::PatternProjectionStep::Variant { declaration } => {
                    declaration.len()
                }
            })
            .sum();
        self.reserve(SemanticWork {
            nested_entries: candidate.path.len().saturating_add(1),
            owned_text_bytes,
            ..SemanticWork::default()
        })?;
        self.parts.guarded_pattern_projections.push(candidate);
        Ok(())
    }

    pub(crate) fn add_point(
        &mut self,
        events: Vec<SemanticEvent>,
        source: SourceMappingId,
        evidence: EvidenceId,
    ) -> Result<ProgramPointId, BuilderAdmissionError> {
        let id = ProgramPointId::try_from_index(self.points.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("program-point"))?;
        self.reserve(SemanticWork {
            program_points: 1,
            events: events.len(),
            // One offset in each adjacency direction.
            nested_entries: 2,
            ..SemanticWork::default()
        })?;
        self.grow_event_scratch(events.len())?;
        let target = self
            .scratch_live_bytes()
            .saturating_add(construction_memory::vector_growth_bytes(
                std::mem::size_of::<PendingPoint>(),
                self.points.len(),
                self.points.capacity(),
            ))
            .saturating_add(construction_memory::vector_growth_bytes(
                std::mem::size_of::<(u32, Option<(ProgramPointId, ControlEdgeKind)>)>(),
                self.predecessors.len(),
                self.predecessors.capacity(),
            ));
        self.reserve_scratch_target(target)?;
        self.points.push(PendingPoint {
            events,
            source,
            evidence,
        });
        self.predecessors.push((0, None));
        Ok(id)
    }

    pub(crate) fn last_event_is_memory(&self, point: ProgramPointId) -> bool {
        self.points[point.index()]
            .events
            .last()
            .is_some_and(|event| {
                matches!(
                    event.effect,
                    SemanticEffect::MemoryLoad { .. }
                        | SemanticEffect::MemoryStore { .. }
                        | SemanticEffect::ValueFlow {
                            kind: crate::analyzer::semantic::ValueFlowKind::MemoryLoad { .. },
                            ..
                        }
                )
            })
    }

    pub(crate) fn event_count(&self, point: ProgramPointId) -> usize {
        self.points[point.index()].events.len()
    }

    pub(crate) fn append_event(
        &mut self,
        point: ProgramPointId,
        event: SemanticEvent,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(point.index() < self.points.len(), "event point must exist");
        self.reserve(SemanticWork {
            events: 1,
            ..SemanticWork::default()
        })?;
        self.grow_event_scratch(1)?;
        self.points[point.index()].events.push(event);
        Ok(())
    }

    /// Retain one normalized decision-point condition.
    ///
    /// The arms are named by destination and edge kind because control-edge IDs
    /// only exist once the canonical table is sorted at freeze time. The caller
    /// must have already added the arm edges: [`Self::seal_unreachable_regions`]
    /// drops an arm whose edge it removes, and the IR validator rejects an arm
    /// that names an edge the guard's point does not have.
    pub(crate) fn add_guard_fact(
        &mut self,
        guard: GuardFactParts,
    ) -> Result<GuardId, BuilderAdmissionError> {
        let id = GuardId::try_from_index(self.parts.guard_facts.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("guard"))?;
        assert_eq!(guard.id, id, "guard facts must use dense builder IDs");
        assert!(
            guard.point.index() < self.points.len(),
            "guard point must exist"
        );
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts.guard_facts.push(guard);
        Ok(id)
    }

    pub(crate) fn add_switch_fact(
        &mut self,
        fact: SwitchFactParts,
    ) -> Result<SwitchFactId, BuilderAdmissionError> {
        let id = SwitchFactId::try_from_index(self.parts.switch_facts.len())
            .map_err(|_| BuilderAdmissionError::IndexOverflow("switch-fact"))?;
        assert_eq!(fact.id, id, "switch facts must use dense builder IDs");
        assert!(
            fact.point.index() < self.points.len(),
            "switch point must exist"
        );
        self.reserve(SemanticWork {
            nested_entries: fact.cases.len().saturating_add(1),
            ..SemanticWork::default()
        })?;
        self.parts.switch_facts.push(fact);
        Ok(id)
    }

    pub(crate) fn add_edge(&mut self, edge: ControlEdge) -> Result<(), BuilderAdmissionError> {
        self.reserve(SemanticWork {
            control_edges: 1,
            // The reverse adjacency retains one procedure-local edge ID.
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        let predecessor = self
            .predecessors
            .get_mut(edge.target_point.index())
            .expect("control-edge target point exists");
        if predecessor.0 == 0 {
            predecessor.1 = Some((edge.source_point, edge.kind));
        }
        predecessor.0 = predecessor.0.saturating_add(1);
        self.parts.control_edges.push(edge);
        Ok(())
    }

    /// Assert that `point` is reached only by one specific edge.
    ///
    /// A lowerer uses this at construction to prove that a point it continues
    /// normally is not a shared entry. This is an assertion, not a fallback:
    /// the topology contract is the lowering's own claim, and a violation is a
    /// producer bug. Issue #16466: a pattern-success point may continue
    /// normally only while the pattern decision is its sole predecessor.
    ///
    /// This check must stay O(1) per call: it reads the point's recorded
    /// predecessor slot and never walks `parts.control_edges`.
    #[doc(hidden)]
    pub fn assert_sole_predecessor(
        &self,
        point: ProgramPointId,
        expected_source: ProgramPointId,
        expected_kind: ControlEdgeKind,
    ) {
        let (count, first) = self
            .predecessors
            .get(point.index())
            .copied()
            .expect("asserted predecessor point exists");
        assert_eq!(
            count, 1,
            "expected exactly one predecessor for {point:?}, got {count} (first {first:?})"
        );
        let (source, kind) = first.expect("a sole predecessor has a source and kind");
        assert_eq!(
            source, expected_source,
            "the sole predecessor of {point:?} is not {expected_source:?}: {source:?}"
        );
        assert_eq!(
            kind, expected_kind,
            "the sole predecessor of {point:?} has the wrong kind: {kind:?}"
        );
    }

    #[doc(hidden)]
    pub fn push_scope(
        &mut self,
        parent: Option<ScopeFrameId>,
        binding: ScopeBinding,
    ) -> Result<ScopeFrameId, BuilderAdmissionError> {
        if let Some(parent) = parent {
            assert!(
                parent.index() < self.scopes.len(),
                "scope parent must already exist"
            );
        }
        // Scope frames have no census lane (#9440 M1): the scope's bytes are
        // charged to the execution reservation before the frame is allocated.
        self.reconcile_scope_scratch(&binding)?;
        let id = ScopeFrameId::try_from_index(self.scopes.len())?;
        let inherited = match parent {
            Some(parent) => self.capture_cleanup_scope(parent)?,
            None => None,
        };
        let region = match &binding {
            ScopeBinding::Cleanup { region } => Some(*region),
            _ => None,
        };
        self.cleanup_scopes.push(PendingCleanupScope {
            head: inherited,
            inherited,
            region,
            started: false,
            actions: Vec::new(),
            owners: Vec::new(),
        });
        if let Some(region) = region {
            assert!(self.region_scopes.insert(region, id).is_none());
        }
        let targets = std::array::from_fn(|index| {
            let kind = COMPLETION_KINDS[index];
            binding_target(&binding, kind, None)
                .map(|target| (id, target))
                .or_else(|| parent.and_then(|parent| self.scopes[parent.index()].targets[index]))
        });
        let labeled = if matches!(
            &binding,
            ScopeBinding::Disconnected { .. }
                | ScopeBinding::Loop { label: Some(_), .. }
                | ScopeBinding::Breakable { label: Some(_), .. }
        ) {
            Some(id)
        } else {
            parent.and_then(|parent| self.scopes[parent.index()].labeled)
        };
        let function_throw_target = match &binding {
            ScopeBinding::Function { throw_target, .. } => Some(*throw_target),
            _ => parent.and_then(|parent| self.scopes[parent.index()].function_throw_target),
        };
        self.scopes.push(ScopeFrame {
            function_throw_target,
            parent,
            binding,
            targets,
            labeled,
        });
        Ok(id)
    }

    /// Reserve the scratch bytes of one new scope frame before it is
    /// allocated: the frame, its pending cleanup scope, and its possible
    /// region entry. Scope frames carry no census lane, so this is the only
    /// charge they get (#9440 M1).
    fn reconcile_scope_scratch(
        &mut self,
        binding: &ScopeBinding,
    ) -> Result<(), BuilderAdmissionError> {
        // A full Vec may allocate a new doubled backing while the old one is
        // still live. A small Vec starts with at most four elements. Charge
        // the whole new backing before either push, not one element after it.
        let growth = |len: usize, capacity: usize, element: usize| {
            if len < capacity {
                0
            } else {
                construction_memory::capacity_bytes(element, capacity.saturating_mul(2).max(4))
            }
        };
        let label_bytes = match binding {
            ScopeBinding::Breakable {
                label: Some(label), ..
            }
            | ScopeBinding::Loop {
                label: Some(label), ..
            } => construction_memory::capacity_bytes(1, label.len()),
            _ => 0,
        };
        let mut target = self
            .scratch_live_bytes()
            .saturating_add(growth(
                self.scopes.len(),
                self.scopes.capacity(),
                std::mem::size_of::<ScopeFrame>(),
            ))
            .saturating_add(growth(
                self.cleanup_scopes.len(),
                self.cleanup_scopes.capacity(),
                std::mem::size_of::<PendingCleanupScope>(),
            ))
            .saturating_add(label_bytes);
        if matches!(binding, ScopeBinding::Cleanup { .. })
            && self.region_scopes.len() == self.region_scopes.capacity()
        {
            target = target.saturating_add(construction_memory::hash_capacity_bytes(
                std::mem::size_of::<(CleanupRegionId, ScopeFrameId)>(),
                self.region_scopes
                    .capacity()
                    .saturating_mul(2)
                    .saturating_add(1)
                    .max(3),
            ));
        }
        let held = self.scratch_memory.bytes() as u64;
        if target > held {
            let delta = usize::try_from(target - held).unwrap_or(usize::MAX);
            self.scratch_memory
                .reserve(delta)
                .map_err(|error| self.memory_stop(error))?;
        }
        self.scope_label_bytes = self.scope_label_bytes.saturating_add(label_bytes);
        Ok(())
    }

    /// Append one ordered lifecycle action to a cleanup scope.
    #[allow(dead_code)] // Lane C consumes this producer hook in the dependent change.
    #[doc(hidden)]
    pub fn register_scope_cleanup_action(
        &mut self,
        scope: ScopeFrameId,
        action: ScopeCleanupAction,
    ) -> Result<(), BuilderAdmissionError> {
        self.register_scope_cleanup_entry(
            scope,
            CleanupActionEntry {
                action,
                incomplete: None,
            },
        )
    }

    pub fn register_scope_cleanup_entry(
        &mut self,
        scope: ScopeFrameId,
        entry: CleanupActionEntry,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(
            matches!(
                self.scopes[scope.index()].binding,
                ScopeBinding::Cleanup { .. }
            ),
            "cleanup actions belong to cleanup scope frames"
        );
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        #[cfg(debug_assertions)]
        {
            let (len, capacity) = self
                .scope_cleanup_actions
                .get(&scope)
                .map_or((0, 0), |actions| (actions.len(), actions.capacity()));
            let map = if self.scope_cleanup_actions.contains_key(&scope) {
                0
            } else {
                construction_memory::hash_growth_bytes(
                    std::mem::size_of::<(ScopeFrameId, Vec<CleanupActionEntry>)>(),
                    self.scope_cleanup_actions.len(),
                    self.scope_cleanup_actions.capacity(),
                    1,
                )
            };
            let vector = construction_memory::vector_growth_bytes(
                std::mem::size_of::<CleanupActionEntry>(),
                len,
                capacity,
            );
            self.grow_scratch_bytes(map.saturating_add(vector).saturating_add(
                super::retained_weight::cleanup_action_clone_heap_bytes(&entry),
            ))?;
            self.scope_cleanup_actions
                .entry(scope)
                .or_default()
                .push(entry.clone());
        }
        self.cleanup_scopes[scope.index()].actions.push(entry);
        Ok(())
    }

    /// Register owner metadata once, independently of the exits that use it.
    pub fn register_scope_cleanup_owner(
        &mut self,
        scope: ScopeFrameId,
        owner: CleanupOwnerEntry,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(matches!(
            self.scopes[scope.index()].binding,
            ScopeBinding::Cleanup { .. }
        ));
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.cleanup_scopes[scope.index()].owners.push(owner);
        Ok(())
    }

    fn intern_cleanup_node(
        &mut self,
        node: CleanupChainNode,
    ) -> Result<CleanupChainNodeId, BuilderAdmissionError> {
        if let Some((_, scratch)) = self.cleanup_chains.intern_growth_bytes(&node) {
            let clone = super::retained_weight::cleanup_node_clone_heap_bytes(&node);
            self.grow_scratch_bytes((scratch as u64).saturating_add(clone))?;
        }
        self.cleanup_chains.intern(node).map_err(|_| {
            self.memory_stop(construction_memory::construction_overflow(usize::MAX, 1))
        })
    }

    /// Freeze this scope's pending buffer. Previously captured chunks never change.
    fn capture_cleanup_scope(
        &mut self,
        scope: ScopeFrameId,
    ) -> Result<Option<CleanupChainNodeId>, BuilderAdmissionError> {
        let pending = &mut self.cleanup_scopes[scope.index()];
        if pending.region.is_some()
            && (!pending.started || !pending.actions.is_empty() || !pending.owners.is_empty())
        {
            let node = CleanupChainNode {
                parent: pending.head,
                region: if pending.started {
                    None
                } else {
                    pending.region
                },
                actions: std::mem::take(&mut pending.actions).into_boxed_slice(),
                owners: std::mem::take(&mut pending.owners).into_boxed_slice(),
            };
            // Scope capture has no node census of its own, so admit the
            // prospective retained-node backing separately from the already
            // counted action and owner rows.
            if let Some((parts, _)) = self.cleanup_chains.intern_growth_bytes(&node) {
                self.grow_parts(parts as u64)?;
            }
            let head = self.intern_cleanup_node(node)?;
            let pending = &mut self.cleanup_scopes[scope.index()];
            pending.head = Some(head);
            pending.started = true;
        }
        Ok(self.cleanup_scopes[scope.index()].head)
    }

    /// Capture the immutable cleanup path through `scope`, excluding `stop_before`.
    pub fn capture_cleanup_segment(
        &mut self,
        scope: ScopeFrameId,
        stop_before: Option<ScopeFrameId>,
    ) -> Result<CleanupSegment, BuilderAdmissionError> {
        let head = self.capture_cleanup_scope(scope)?;
        let stop = match stop_before {
            Some(stop) => self.capture_cleanup_scope(stop)?,
            None => None,
        };
        Ok(CleanupSegment { head, stop })
    }

    /// Capture only the entries registered in this scope.
    pub fn capture_local_cleanup_segment(
        &mut self,
        scope: ScopeFrameId,
    ) -> Result<CleanupSegment, BuilderAdmissionError> {
        let head = self.capture_cleanup_scope(scope)?;
        Ok(CleanupSegment {
            head,
            stop: self.cleanup_scopes[scope.index()].inherited,
        })
    }

    pub fn cleanup_action(&self, cursor: CleanupActionCursor) -> &CleanupActionEntry {
        self.cleanup_chains.action(cursor)
    }

    pub fn append_direct_incomplete(
        &mut self,
        fact: crate::analyzer::semantic::SemanticIncompleteFact,
    ) -> Result<(), BuilderAdmissionError> {
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts.incomplete_facts.push(fact);
        Ok(())
    }

    pub fn append_direct_pointer_invalidation(
        &mut self,
        fact: crate::analyzer::semantic::PointerInvalidation,
    ) -> Result<(), BuilderAdmissionError> {
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.parts.pointer_invalidations.push(fact);
        Ok(())
    }

    /// Cover each immutable node once at a lifetime destination.
    pub fn append_lifetime_end_anchor(
        &mut self,
        segment: CleanupSegment,
        destination: CompletionTarget,
    ) -> Result<(), BuilderAdmissionError> {
        // The coverage-set growth has no census lane; reserve the walked
        // nodes' bytes before the first insert (#9440 M1).
        let mut walked = 0usize;
        let mut cursor = segment.head;
        while cursor != segment.stop {
            let node = cursor.expect("nonempty cleanup prefix has a head");
            if self
                .lifetime_coverage
                .contains(&(destination.target(), node))
            {
                break;
            }
            walked += 1;
            cursor = self.cleanup_chains.node(node).parent;
        }
        self.grow_scratch_bytes(construction_memory::hash_growth_bytes(
            std::mem::size_of::<(ProgramPointId, CleanupChainNodeId)>(),
            self.lifetime_coverage.len(),
            self.lifetime_coverage.capacity(),
            walked,
        ))?;
        let mut stop = segment.head;
        while stop != segment.stop {
            self.note_cleanup_construction_step();
            let node = stop.expect("nonempty cleanup prefix has a head");
            if !self.lifetime_coverage.insert((destination.target(), node)) {
                break;
            }
            stop = self.cleanup_chains.node(node).parent;
        }
        let uncovered = CleanupSegment {
            head: segment.head,
            stop,
        };
        if !uncovered.is_empty() {
            self.append_cleanup_anchor(
                destination.target(),
                uncovered,
                destination,
                CleanupAnchorPurpose::LifetimeEnd,
                None,
            )?;
        }
        Ok(())
    }

    /// Publish one compact relation, recording the direct-row insertion boundaries.
    pub fn append_cleanup_anchor(
        &mut self,
        point: ProgramPointId,
        segment: CleanupSegment,
        destination: CompletionTarget,
        purpose: CleanupAnchorPurpose,
        projection: Option<CleanupProjectionId>,
    ) -> Result<(), BuilderAdmissionError> {
        assert!(point.index() < self.points.len());
        assert!(destination.target.index() < self.points.len());
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        let offset = |count| {
            u32::try_from(count).map_err(|_| BuilderAdmissionError::IndexOverflow("direct fact"))
        };
        self.cleanup_chains.append_anchor(CleanupAnchor {
            point,
            segment,
            destination: destination.target,
            destination_kind: destination.kind,
            edge_kind: destination.edge_kind,
            purpose,
            projection,
            drop_offset: offset(self.parts.drops.len())?,
            scope_end_offset: offset(self.parts.scope_ends.len())?,
            incomplete_offset: offset(self.parts.incomplete_facts.len())?,
            pointer_invalidation_offset: offset(self.parts.pointer_invalidations.len())?,
        });
        Ok(())
    }

    #[allow(dead_code)] // Lane C consumes this producer hook in the dependent change.
    fn add_cleanup_action_fact(
        &mut self,
        point: ProgramPointId,
        action: &ScopeCleanupAction,
    ) -> Result<(), BuilderAdmissionError> {
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        match action {
            ScopeCleanupAction::Drop {
                place,
                behavior,
                source,
                evidence,
            } => self.parts.drops.push(DropFact {
                place: place.clone(),
                point,
                behavior: behavior.clone(),
                source: *source,
                evidence: *evidence,
            }),
            ScopeCleanupAction::ScopeEnd {
                place,
                source,
                evidence,
            } => self.parts.scope_ends.push(ScopeEndFact {
                place: place.clone(),
                at: ScopeEndAt::Point(point),
                source: *source,
                evidence: *evidence,
            }),
        }
        Ok(())
    }

    #[allow(dead_code)] // Lane C consumes this producer hook in the dependent change.
    #[doc(hidden)]
    pub fn emit_cleanup_action_fact(
        &mut self,
        point: ProgramPointId,
        action: &ScopeCleanupAction,
    ) -> Result<(), BuilderAdmissionError> {
        self.add_cleanup_action_fact(point, action)
    }

    /// Resolve an abrupt completion by walking persistent parent-linked scope
    /// frames iteratively. Cleanup regions are returned inner-to-outer.
    #[doc(hidden)]
    pub fn resolve_completion(
        &mut self,
        scope: ScopeFrameId,
        request: &CompletionRequest<'_>,
    ) -> Result<Option<CompletionRoute>, BuilderAdmissionError> {
        let Some((stop, destination)) = self.completion_target(scope, request) else {
            return Ok(None);
        };
        let segment = self.capture_cleanup_segment(scope, Some(stop))?;
        #[cfg(debug_assertions)]
        self.assert_live_cleanup_segment(scope, Some(stop), segment)?;
        Ok(Some(CompletionRoute {
            destination,
            segment,
            projection: None,
        }))
    }

    fn completion_target(
        &self,
        scope: ScopeFrameId,
        request: &CompletionRequest<'_>,
    ) -> Option<(ScopeFrameId, CompletionTarget)> {
        if request.label.is_none()
            || !matches!(
                request.kind,
                CompletionKind::Break | CompletionKind::Continue
            )
        {
            return self.scopes.get(scope.index())?.targets[request.kind as usize];
        }
        let mut cursor = self.scopes.get(scope.index())?.labeled;
        while let Some(id) = cursor {
            let frame = &self.scopes[id.index()];
            if let Some(target) = binding_target(&frame.binding, request.kind, request.label) {
                return Some((id, target));
            }
            cursor = frame
                .parent
                .and_then(|parent| self.scopes[parent.index()].labeled);
        }
        None
    }

    #[cfg(debug_assertions)]
    fn assert_live_cleanup_segment(
        &self,
        scope: ScopeFrameId,
        stop: Option<ScopeFrameId>,
        segment: CleanupSegment,
    ) -> Result<(), BuilderAdmissionError> {
        let mut live_count = 0usize;
        let mut cursor = Some(scope);
        while cursor != stop {
            let id = cursor.expect("cleanup stop is an ancestor scope");
            let frame = &self.scopes[id.index()];
            if matches!(frame.binding, ScopeBinding::Cleanup { .. }) {
                live_count = live_count
                    .saturating_add(1)
                    .saturating_add(self.scope_cleanup_actions.get(&id).map_or(0, Vec::len));
            }
            cursor = frame.parent;
        }
        let mut node_count = 0usize;
        let mut frozen_count = 0usize;
        let mut cursor = segment.head;
        while cursor != segment.stop {
            let node = self
                .cleanup_chains
                .node(cursor.expect("valid cleanup segment"));
            node_count = node_count.saturating_add(1);
            frozen_count = frozen_count
                .saturating_add(node.actions.len())
                .saturating_add(usize::from(node.region.is_some()));
            cursor = node.parent;
        }
        let bytes = construction_memory::capacity_bytes(
            std::mem::size_of::<CleanupEntryRef<'_>>(),
            live_count.saturating_mul(4),
        )
        .saturating_add(construction_memory::capacity_bytes(
            std::mem::size_of::<CleanupEntryRef<'_>>(),
            frozen_count.saturating_mul(4),
        ))
        .saturating_add(construction_memory::capacity_bytes(
            std::mem::size_of::<(CleanupChainNodeId, &CleanupChainNode)>(),
            node_count.saturating_mul(4),
        ));
        let mut scratch = ConstructionReservation::tracked(
            self.budget_snapshot.execution_memory(),
            self.lowering_memory.clone(),
        );
        scratch
            .reserve(usize::try_from(bytes).unwrap_or(usize::MAX))
            .map_err(|error| self.memory_stop(error))?;
        let mut live = Vec::new();
        let mut cursor = Some(scope);
        while cursor != stop {
            let id = cursor.expect("cleanup stop is an ancestor scope");
            let frame = &self.scopes[id.index()];
            if let ScopeBinding::Cleanup { region } = frame.binding {
                if let Some(actions) = self.scope_cleanup_actions.get(&id) {
                    live.extend(actions.iter().map(CleanupEntryRef::Action));
                }
                live.push(CleanupEntryRef::Region(region));
            }
            cursor = frame.parent;
        }
        let frozen: Vec<_> = self
            .cleanup_chains
            .entries(segment)
            .filter(|entry| !matches!(entry, CleanupEntryRef::Owner(_)))
            .collect();
        debug_assert_eq!(
            frozen, live,
            "frozen cleanup chain differs from live ancestor walk"
        );
        Ok(())
    }

    pub fn mark_implicit_lifetime_region(&mut self, region: CleanupRegionId) {
        self.cleanup_chains.mark_implicit_lifetime_region(region);
    }

    /// Construction-only prefix differences: destructors, incompletes, explicit regions.
    pub fn cleanup_route_counts(&self, route: &CompletionRoute) -> [usize; 3] {
        self.cleanup_chains
            .route_counts(route.segment, route.projection)
    }

    pub fn cleanup_entries(
        &self,
        route: &CompletionRoute,
    ) -> crate::analyzer::semantic::ir::CleanupRouteEntries<'_> {
        self.cleanup_chains
            .route_entries(route.segment, route.projection)
    }

    pub fn cleanup_regions(
        &self,
        route: &CompletionRoute,
    ) -> impl Iterator<Item = CleanupRegionId> + '_ {
        self.cleanup_chains
            .entries(route.segment)
            .filter_map(|entry| match entry {
                CleanupEntryRef::Region(region) => Some(region),
                _ => None,
            })
    }

    /// Whether an abrupt throw from `scope` leaves this procedure directly:
    /// the resolved route targets the nearest function frame's throw target
    /// and crosses no cleanup region.
    ///
    /// An adapter that omits an operation's implicit-exception edge uses this
    /// to retain the `NonRejoiningExceptionalExit` proof: such a route cannot
    /// resume the procedure's normal evaluation, and it enters no handler or
    /// cleanup user code. A route that lands in a handler frame, crosses a
    /// cleanup region, or cannot resolve keeps the discharge closed.
    #[doc(hidden)]
    pub fn throw_exits_procedure(
        &mut self,
        scope: ScopeFrameId,
    ) -> Result<bool, BuilderAdmissionError> {
        let Some(route) =
            self.resolve_completion(scope, &CompletionRequest::new(CompletionKind::Throw, None))?
        else {
            return Ok(false);
        };
        Ok(route.segment.is_empty()
            && self
                .nearest_function_throw_target(scope)
                .is_some_and(|throw_target| route.destination().target() == throw_target))
    }

    fn nearest_function_throw_target(&self, scope: ScopeFrameId) -> Option<ProgramPointId> {
        self.scopes.get(scope.index())?.function_throw_target
    }

    #[doc(hidden)]
    pub fn normal_cleanup_completion(
        &mut self,
        region: CleanupRegionId,
        target: ProgramPointId,
    ) -> Result<CompletionRoute, BuilderAdmissionError> {
        let scope = self.region_scopes[&region];
        let segment = self.capture_local_cleanup_segment(scope)?;
        #[cfg(debug_assertions)]
        self.assert_live_cleanup_segment(scope, self.scopes[scope.index()].parent, segment)?;
        Ok(CompletionRoute {
            destination: CompletionTarget::new(
                CompletionKind::Normal,
                target,
                ControlEdgeKind::Normal,
            ),
            segment,
            projection: None,
        })
    }

    pub fn normal_cleanup_completion_until(
        &mut self,
        scope: ScopeFrameId,
        stop_before: ScopeFrameId,
        target: ProgramPointId,
    ) -> Result<CompletionRoute, BuilderAdmissionError> {
        let segment = self.capture_cleanup_segment(scope, Some(stop_before))?;
        #[cfg(debug_assertions)]
        self.assert_live_cleanup_segment(scope, Some(stop_before), segment)?;
        Ok(CompletionRoute {
            destination: CompletionTarget::new(
                CompletionKind::Normal,
                target,
                ControlEdgeKind::Normal,
            ),
            segment,
            projection: None,
        })
    }

    pub fn resolve_cancellation(
        &mut self,
        scope: ScopeFrameId,
        target: ProgramPointId,
        live_places: &[SemanticPlace],
    ) -> Result<Option<CompletionRoute>, BuilderAdmissionError> {
        let mut cursor = Some(scope);
        let stop = loop {
            let Some(id) = cursor else {
                return Ok(None);
            };
            let frame = &self.scopes[id.index()];
            if matches!(frame.binding, ScopeBinding::Function { .. }) {
                break id;
            }
            cursor = frame.parent;
        };
        let segment = self.capture_cleanup_segment(scope, Some(stop))?;
        #[cfg(debug_assertions)]
        self.assert_live_cleanup_segment(scope, Some(stop), segment)?;

        // The route iterator stages chunks and the selected vector becomes a
        // canonical projection key. Count their maximum sizes before either
        // allocation. Only the iterator's chunk buffer dies at this call.
        let mut nodes = 0usize;
        let mut actions = 0usize;
        let mut walk = segment.head;
        while walk != segment.stop {
            let node = self
                .cleanup_chains
                .node(walk.expect("valid cleanup segment"));
            nodes = nodes.saturating_add(1);
            actions = actions.saturating_add(node.actions.len());
            walk = node.parent;
        }
        self.grow_scratch_bytes(construction_memory::capacity_bytes(
            std::mem::size_of::<CleanupActionCursor>(),
            actions.saturating_mul(4),
        ))?;
        let mut chunks = ConstructionReservation::tracked(
            self.budget_snapshot.execution_memory(),
            self.lowering_memory.clone(),
        );
        let chunk_bytes = construction_memory::capacity_bytes(
            std::mem::size_of::<(CleanupChainNodeId, &CleanupChainNode)>(),
            nodes.saturating_mul(4),
        );
        chunks
            .reserve(usize::try_from(chunk_bytes).unwrap_or(usize::MAX))
            .map_err(|error| self.memory_stop(error))?;
        let mut selected = Vec::new();
        let mut entries = self.cleanup_chains.entries(segment);
        while let Some((cursor, entry)) = entries.next_action() {
            if live_places.contains(entry.action.place()) {
                selected.push(cursor);
            }
        }
        drop(entries);
        if let Some((parts, scratch)) = self.cleanup_chains.projection_growth_bytes(&selected) {
            self.grow_parts(parts as u64)?;
            self.grow_scratch_bytes(scratch as u64)?;
        }
        let projection = self
            .cleanup_chains
            .intern_projection(selected)
            .map_err(|_| BuilderAdmissionError::IndexOverflow("cleanup projection"))?;
        Ok(Some(CompletionRoute {
            destination: CompletionTarget::new(
                CompletionKind::Throw,
                target,
                ControlEdgeKind::Exceptional,
            ),
            segment,
            projection: Some(projection),
        }))
    }

    /// Project route-independent owner obligations onto shared gap-only tails.
    /// `keep` must give the same answer for every route with this reachability.
    /// Stops are part of the key: excluded outer scopes must never enter a gap.
    pub fn filter_cleanup_gap_segment(
        &mut self,
        segment: CleanupSegment,
        origin_reachable: bool,
        mut keep: impl FnMut(crate::analyzer::semantic::ValueId) -> bool,
    ) -> Result<CleanupSegment, BuilderAdmissionError> {
        // The reverse walk first stages a vector of nodes and a separate
        // owner vector per node. Admit those temporary allocations before
        // cloning any owners; the guard dies after the memo is built.
        let mut projected_nodes = 0usize;
        let mut owner_bytes = 0u64;
        let mut count_cursor = segment.head;
        while count_cursor != segment.stop {
            let id = count_cursor.expect("nonempty cleanup segment");
            if self
                .gap_base_projections
                .contains_key(&(id, segment.stop, origin_reachable))
            {
                break;
            }
            let node = self.cleanup_chains.node(id);
            projected_nodes = projected_nodes.saturating_add(1);
            if !node.owners.is_empty() {
                owner_bytes = owner_bytes.saturating_add(construction_memory::capacity_bytes(
                    std::mem::size_of::<CleanupOwnerEntry>(),
                    node.owners.len().saturating_mul(4),
                ));
            }
            count_cursor = node.parent;
        }
        let pending_bytes = construction_memory::capacity_bytes(
            std::mem::size_of::<(
                (CleanupChainNodeId, Option<CleanupChainNodeId>, bool),
                Vec<CleanupOwnerEntry>,
            )>(),
            projected_nodes.saturating_mul(4),
        );
        let mut staged = ConstructionReservation::tracked(
            self.budget_snapshot.execution_memory(),
            self.lowering_memory.clone(),
        );
        staged
            .reserve(
                usize::try_from(pending_bytes.saturating_add(owner_bytes)).unwrap_or(usize::MAX),
            )
            .map_err(|error| self.memory_stop(error))?;
        let mut cursor = segment.head;
        let mut pending = Vec::new();
        let mut head = None;
        while cursor != segment.stop {
            self.note_cleanup_construction_step();
            let id = cursor.expect("nonempty cleanup segment");
            let key = (id, segment.stop, origin_reachable);
            if let Some(projected) = self.gap_base_projections.get(&key) {
                head = *projected;
                break;
            }
            let owner_count = self.cleanup_chains.node(id).owners.len();
            let mut owners = Vec::new();
            for index in 0..owner_count {
                self.note_cleanup_construction_step();
                let owner = &self.cleanup_chains.node(id).owners[index];
                if keep(owner.value) {
                    owners.push(owner.clone());
                }
            }
            pending.push((key, owners));
            cursor = self.cleanup_chains.node(id).parent;
        }
        for (key, owners) in pending.into_iter().rev() {
            self.note_cleanup_construction_step();
            // Admit memo storage and prospective node/owner rows before interning.
            // Charging an intern hit too is conservative and bounds construction.
            self.reserve(SemanticWork {
                nested_entries: 1 + usize::from(!owners.is_empty()) + owners.len(),
                ..SemanticWork::default()
            })?;
            self.grow_scratch_bytes(construction_memory::hash_growth_bytes(
                std::mem::size_of::<(
                    (CleanupChainNodeId, Option<CleanupChainNodeId>, bool),
                    Option<CleanupChainNodeId>,
                )>(),
                self.gap_base_projections.len(),
                self.gap_base_projections.capacity(),
                1,
            ))?;
            if !owners.is_empty() {
                head = Some(self.intern_cleanup_node(CleanupChainNode {
                    parent: head,
                    region: None,
                    actions: Box::new([]),
                    owners: owners.into_boxed_slice(),
                })?);
            }
            self.gap_base_projections.insert(key, head);
        }
        Ok(CleanupSegment { head, stop: None })
    }

    /// Admit a procedure-local deferred cleanup publication descriptor.
    pub fn reserve_deferred_cleanup_route(&mut self) -> Result<(), BuilderAdmissionError> {
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })
    }

    /// Publish only owners first encountered at this procedure exit.
    pub fn cleanup_gap_exit_segment(
        &mut self,
        segment: CleanupSegment,
        point: ProgramPointId,
    ) -> Result<CleanupSegment, BuilderAdmissionError> {
        // The exit-set growth has no census lane (#9440 M1): reserve the
        // walked chain nodes' and their owners' bytes before the first
        // insert, mirroring the walk below.
        let mut walked_nodes = 0usize;
        let mut walked_owners = 0usize;
        let mut cursor = segment.head;
        while cursor != segment.stop {
            let id = cursor.expect("nonempty cleanup segment");
            if self.gap_exit_nodes.contains(&(point, id)) {
                break;
            }
            walked_nodes += 1;
            walked_owners += self.cleanup_chains.node(id).owners.len();
            cursor = self.cleanup_chains.node(id).parent;
        }
        self.grow_scratch_bytes(
            construction_memory::hash_growth_bytes(
                std::mem::size_of::<(ProgramPointId, CleanupChainNodeId)>(),
                self.gap_exit_nodes.len(),
                self.gap_exit_nodes.capacity(),
                walked_nodes,
            )
            .saturating_add(construction_memory::hash_growth_bytes(
                std::mem::size_of::<(ProgramPointId, crate::analyzer::semantic::ValueId)>(),
                self.gap_exit_owners.len(),
                self.gap_exit_owners.capacity(),
                walked_owners,
            ))
            .saturating_add(construction_memory::capacity_bytes(
                std::mem::size_of::<CleanupOwnerEntry>(),
                if walked_owners == 0 {
                    0
                } else {
                    walked_owners.saturating_mul(2).max(4)
                },
            )),
        )?;
        let mut cursor = segment.head;
        let mut owners = Vec::new();
        while cursor != segment.stop {
            self.note_cleanup_construction_step();
            let id = cursor.expect("nonempty cleanup segment");
            if !self.gap_exit_nodes.insert((point, id)) {
                break;
            }
            let owner_count = self.cleanup_chains.node(id).owners.len();
            for _ in 0..owner_count {
                self.note_cleanup_construction_step();
            }
            let node = self.cleanup_chains.node(id);
            cursor = node.parent;
            for owner in &node.owners {
                if self.gap_exit_owners.insert((point, owner.value)) {
                    owners.push(owner.clone());
                }
            }
        }
        if owners.is_empty() {
            return Ok(CleanupSegment::default());
        }
        self.reserve(SemanticWork {
            nested_entries: 1 + owners.len(),
            ..SemanticWork::default()
        })?;
        let head = self.intern_cleanup_node(CleanupChainNode {
            parent: None,
            region: None,
            actions: Box::new([]),
            owners: owners.into_boxed_slice(),
        })?;
        Ok(CleanupSegment {
            head: Some(head),
            stop: None,
        })
    }

    /// Preserve cleanup routing while inserting a final completion continuation.
    #[doc(hidden)]
    pub fn redirect_completion(
        &self,
        mut route: CompletionRoute,
        target: ProgramPointId,
    ) -> CompletionRoute {
        assert!(target.index() < self.points.len());
        route.destination.target = target;
        route
    }

    /// Reserve or reuse the entry point for one cleanup body specialized to
    pub(crate) fn cleanup_node(&self, node: CleanupChainNodeId) -> &CleanupChainNode {
        self.cleanup_chains.node(node)
    }
    pub(crate) fn cleanup_action_cursor(
        &self,
        node: CleanupChainNodeId,
        ordinal: usize,
    ) -> Result<CleanupActionCursor, BuilderAdmissionError> {
        self.cleanup_chains
            .action_cursor(node, ordinal)
            .map_err(|_| BuilderAdmissionError::IndexOverflow("cleanup action"))
    }
    pub(crate) fn cleanup_projection(
        &self,
        route: &CompletionRoute,
    ) -> Option<&[CleanupActionCursor]> {
        route
            .projection
            .map(|id| self.cleanup_chains.projection(id))
    }
    pub(crate) fn cleanup_plan(
        &self,
        route: &CompletionRoute,
        node: CleanupChainNodeId,
    ) -> Option<ProgramPointId> {
        self.cleanup_plans
            .get(&CleanupPlanKey {
                node,
                stop: route.segment.stop,
                destination: route.destination,
                projection: route.projection,
            })
            .copied()
    }
    pub(crate) fn remember_cleanup_plan(
        &mut self,
        route: &CompletionRoute,
        node: CleanupChainNodeId,
        point: ProgramPointId,
    ) -> Result<(), BuilderAdmissionError> {
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        assert!(
            self.cleanup_plans
                .insert(
                    CleanupPlanKey {
                        node,
                        stop: route.segment.stop,
                        destination: route.destination,
                        projection: route.projection
                    },
                    point
                )
                .is_none()
        );
        Ok(())
    }

    /// an exact abrupt destination and remaining outer-cleanup chain.
    pub(crate) fn cleanup_specialization_entry(
        &self,
        route: &CompletionRoute,
        cursor: CleanupChainNodeId,
    ) -> Option<ProgramPointId> {
        self.cleanup_specializations
            .get(&cleanup_key(route, cursor))
            .copied()
    }

    #[doc(hidden)]
    pub fn cleanup_specialization(
        &mut self,
        route: &CompletionRoute,
        cursor: CleanupChainNodeId,
        source: SourceMappingId,
        evidence: EvidenceId,
    ) -> Result<(ProgramPointId, bool), BuilderAdmissionError> {
        let key = cleanup_key(route, cursor);
        if let Some(point) = self.cleanup_specializations.get(&key).copied() {
            return Ok((point, false));
        }
        let point = self.add_point(Vec::new(), source, evidence)?;
        self.reserve(SemanticWork {
            nested_entries: 1,
            ..SemanticWork::default()
        })?;
        self.cleanup_specializations.insert(key, point);
        Ok((point, true))
    }

    /// Drive an opaque language task stack without Rust recursion.
    pub(crate) fn drive_iteratively<T, E>(
        &mut self,
        initial: T,
        cancellation: &crate::analyzer::semantic::CancellationToken,
        mut step: impl FnMut(&mut Self, T, &mut Vec<T>) -> Result<(), E>,
    ) -> Result<(), DriveError<E>> {
        let mut work = vec![initial];
        while let Some(item) = work.pop() {
            if cancellation.is_cancelled() {
                return Err(DriveError::Cancelled);
            }
            step(self, item, &mut work).map_err(DriveError::Step)?;
            self.budget_snapshot
                .check_admission(self.prospective_work)
                .map_err(DriveError::ExceededBudget)?;
        }
        Ok(())
    }

    /// Close every entry-unreachable region over itself before freezing.
    ///
    /// Syntax lowerers deliberately retain dead source, but a missed
    /// statement-specific abruptness case must never let that detached region
    /// reconnect to live control or either real procedure exit. Internal dead
    /// edges remain intact, including call continuations and cleanup chains.
    #[doc(hidden)]
    pub fn seal_unreachable_regions(
        &mut self,
        entry: ProgramPointId,
        normal_exit: ProgramPointId,
        exceptional_exit: ProgramPointId,
        cancellation: &crate::analyzer::semantic::CancellationToken,
    ) -> Result<Box<[bool]>, ReachabilitySealCancelled> {
        self.semantics_sealed = true;
        let point_count = self.points.len();
        for (point, label) in [
            (entry, "entry"),
            (normal_exit, "normal exit"),
            (exceptional_exit, "exceptional exit"),
        ] {
            assert!(
                point.index() < point_count,
                "{label} must be allocated before sealing unreachable regions"
            );
        }

        let mut outgoing = vec![Vec::new(); point_count];
        for edge in &self.parts.control_edges {
            if cancellation.is_cancelled() {
                return Err(ReachabilitySealCancelled);
            }
            assert!(
                edge.source_point.index() < point_count && edge.target_point.index() < point_count,
                "builder edge endpoints must exist before reachability sealing"
            );
            outgoing[edge.source_point.index()].push(edge.target_point);
        }

        let mut reachable = vec![false; point_count];
        let mut stack = vec![entry];
        while let Some(point) = stack.pop() {
            if cancellation.is_cancelled() {
                return Err(ReachabilitySealCancelled);
            }
            if std::mem::replace(&mut reachable[point.index()], true) {
                continue;
            }
            stack.extend(outgoing[point.index()].iter().copied());
        }

        let mut keep = Vec::with_capacity(self.parts.control_edges.len());
        let mut removed = 0usize;
        for edge in &self.parts.control_edges {
            if cancellation.is_cancelled() {
                return Err(ReachabilitySealCancelled);
            }
            let source_reachable = reachable[edge.source_point.index()];
            let target_reachable = reachable[edge.target_point.index()];
            let targets_real_exit =
                edge.target_point == normal_exit || edge.target_point == exceptional_exit;
            let retain = source_reachable || (!target_reachable && !targets_real_exit);
            keep.push(retain);
            removed += usize::from(!retain);
        }

        if removed != 0 {
            let mut index = 0usize;
            self.parts.control_edges.retain(|_| {
                let retain = keep[index];
                index += 1;
                retain
            });
            // A guard arm names an edge, so an arm whose edge just went away is
            // no longer a claim this procedure can make. Clearing it keeps the
            // predicate -- the fact that a constant condition was here survives
            // the seal -- while the arm honestly reports that the frozen CFG
            // has no such successor.
            if !self.parts.guard_facts.is_empty() {
                let surviving = self
                    .parts
                    .control_edges
                    .iter()
                    .map(|edge| (edge.source_point, edge.target_point, edge.kind))
                    .collect::<HashSet<_>>();
                for guard in &mut self.parts.guard_facts {
                    let point = guard.point;
                    let retain_arm = |arm: &mut Option<crate::analyzer::semantic::GuardArm>| {
                        if arm.is_some_and(|arm| {
                            !surviving.contains(&(point, arm.target_point, arm.kind))
                        }) {
                            *arm = None;
                        }
                    };
                    retain_arm(&mut guard.true_arm);
                    retain_arm(&mut guard.false_arm);
                }
            }
            self.prospective_work.control_edges = self
                .prospective_work
                .control_edges
                .checked_sub(removed)
                .expect("removed edges were previously budgeted");
            self.prospective_work.nested_entries = self
                .prospective_work
                .nested_entries
                .checked_sub(removed)
                .expect("each removed edge owned one reverse-adjacency entry");
        }
        Ok(reachable.into_boxed_slice())
    }

    /// Retain the seal witness only for the final-parts test census.
    #[doc(hidden)]
    pub fn set_census_sealed_reachability(&mut self, reachable: Box<[bool]>) {
        self.parts.set_census_sealed_reachability(reachable);
    }

    #[doc(hidden)]
    pub fn finish_with_work(
        mut self,
        cancellation: &brokk_bifrost_core::cancellation::CancellationToken,
    ) -> Result<(ProcedureSemanticsParts, SemanticWork), FinishError> {
        debug_assert_eq!(
            self.gaps_by_point_capability
                .values()
                .map(Vec::len)
                .sum::<usize>(),
            self.parts.gaps.len()
        );
        for index in 0..self.cleanup_scopes.len() {
            if cancellation.is_cancelled() {
                return Err(FinishError::Cancelled);
            }
            self.capture_cleanup_scope(ScopeFrameId::try_from_index(index)?)?;
        }
        self.record_cleanup_census()?;
        // Finalization borrows the pending rows and reserves every allocation
        // before it is made (#9440 M1); the builder keeps only the parts.
        let pending = std::mem::take(&mut self.points);
        let rich_edges = std::mem::take(&mut self.parts.control_edges);
        let (blocks, points, derived_work) = {
            let mut memory = FinalizationMemory {
                scratch: &mut self.scratch_memory,
                parts: &mut self.parts_memory,
            };
            derive_blocks(
                &pending,
                &rich_edges,
                &self.budget_snapshot,
                self.prospective_work,
                cancellation,
                &mut memory,
            )?
        };
        self.parts.control_edges = rich_edges;
        drop(pending);
        self.prospective_work = self.prospective_work.conservative_add(derived_work);
        {
            let _cleanup_scratch = self.reserve_cleanup_finalization()?;
            self.parts.cleanup_chains =
                self.cleanup_chains.finish(cancellation).map_err(|error| {
                    use crate::analyzer::semantic::ir::CleanupChainsError;
                    match error {
                        CleanupChainsError::Cancelled => FinishError::Cancelled,
                        CleanupChainsError::IndexOverflow(kind) => FinishError::IndexOverflow(kind),
                        other => panic!("lowering produced an invalid cleanup arena: {other:?}"),
                    }
                })?;
        }
        self.parts.blocks = blocks;
        self.parts.points = points;
        // The remaining scratch collections are dropped with the builder at
        // return. Keep their guard until then, after the collections die.
        // H1/H3: the parts reservation travels with the parts through
        // validation and publication in the lowering's shared accumulator; it
        // is released only after the retention charge, or resized in place
        // when retention refuses.
        if let Some(lowering) = &self.lowering_memory {
            let mut lowering = lowering.lock().expect("lowering memory poisoned");
            let mut parts_memory = ConstructionReservation::default();
            std::mem::swap(&mut parts_memory, &mut self.parts_memory);
            lowering.hand_over_parts(parts_memory);
        }
        Ok((
            self.parts,
            self.prospective_work.conservative_add(self.traversal_work),
        ))
    }

    /// The single prospective admission point for builder rows (#9440 M1):
    /// checks the row census, then reserves the census call's computed bytes
    /// before the caller allocates the rows it covers. A refused reservation
    /// is a typed stop here; callers never see a partial admission.
    fn reserve(&mut self, work: SemanticWork) -> Result<(), BuilderAdmissionError> {
        let candidate = self
            .prospective_work
            .checked_add(work)
            .unwrap_or(SemanticWork::uniform(usize::MAX));
        self.budget_snapshot.check_admission(candidate)?;
        self.grow_parts(construction_memory::parts_census_bytes(work))?;
        self.reconcile_scratch()?;
        self.prospective_work = candidate;
        Ok(())
    }
}

fn cleanup_key(route: &CompletionRoute, cursor: CleanupChainNodeId) -> CleanupKey {
    CleanupKey {
        cursor,
        stop: route.segment.stop,
        destination: route.destination,
        projection: route.projection,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub struct ReachabilitySealCancelled;

/// Work retained by a newly initialized procedure CFG before points or
/// adapter-owned rows are added.
///
/// Inventory preflight and the actual CFG builder both use this estimator so
/// additions to the base provenance or locator representation cannot drift.
pub(crate) fn initial_procedure_cfg_work<'locator>(
    procedure_locator: &SemanticLocator,
    source_mapping_locators: impl IntoIterator<Item = &'locator SemanticLocator>,
    evidence_source_counts: impl IntoIterator<Item = usize>,
) -> SemanticWork {
    let mut work = SemanticWork {
        procedures: 1,
        // Each frozen CFG retains two offset arrays, even with no points.
        nested_entries: 2,
        ..SemanticWork::default()
    };
    work = work.conservative_add(locator_work(procedure_locator, 2));
    for locator in source_mapping_locators {
        work.source_mappings = work.source_mappings.saturating_add(1);
        work = work.conservative_add(locator_work(locator, 1));
    }
    for source_count in evidence_source_counts {
        work.evidence = work.evidence.saturating_add(1);
        work.nested_entries = work.nested_entries.saturating_add(source_count);
    }
    work
}

fn locator_work(locator: &SemanticLocator, copies: usize) -> SemanticWork {
    let work = crate::analyzer::semantic::workspace_oracle::semantic_locator_work(locator);
    SemanticWork {
        nested_entries: work.nested_entries.saturating_mul(copies),
        owned_text_bytes: work.owned_text_bytes.saturating_mul(copies),
        ..SemanticWork::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct ScopeFrameId(u32);

impl ScopeFrameId {
    fn try_from_index(index: usize) -> Result<Self, BuilderAdmissionError> {
        u32::try_from(index)
            .map(Self)
            .map_err(|_| BuilderAdmissionError::IndexOverflow("scope frame"))
    }

    const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub enum ScopeBinding {
    /// Terminal targets for syntactically retained but unreachable regions.
    /// Every abrupt completion is intercepted before it can reconnect the
    /// detached region to a live outer loop, switch, handler, or function.
    Disconnected {
        normal_target: ProgramPointId,
        exceptional_target: ProgramPointId,
        control_target: ProgramPointId,
    },
    Function {
        return_target: ProgramPointId,
        throw_target: ProgramPointId,
    },
    /// Merge target for a construct-specific value-producing completion, such
    /// as Java switch-expression `yield`. The nearest frame wins.
    Yieldable {
        yield_target: ProgramPointId,
        yield_edge_kind: ControlEdgeKind,
    },
    Breakable {
        label: Option<Box<str>>,
        /// Whether an unlabeled `break` targets this construct. Switches do;
        /// labeled blocks and statements do not.
        accepts_unlabeled: bool,
        break_target: ProgramPointId,
        break_edge_kind: ControlEdgeKind,
    },
    Loop {
        label: Option<Box<str>>,
        break_target: ProgramPointId,
        break_edge_kind: ControlEdgeKind,
        continue_target: ProgramPointId,
        continue_edge_kind: ControlEdgeKind,
    },
    Handler {
        entry: ProgramPointId,
    },
    Cleanup {
        region: CleanupRegionId,
    },
}

const COMPLETION_KINDS: [CompletionKind; 6] = [
    CompletionKind::Normal,
    CompletionKind::Return,
    CompletionKind::Throw,
    CompletionKind::Break,
    CompletionKind::Continue,
    CompletionKind::Yield,
];

fn binding_target(
    binding: &ScopeBinding,
    kind: CompletionKind,
    label: Option<&str>,
) -> Option<CompletionTarget> {
    let (target, edge) = match (binding, kind) {
        (ScopeBinding::Disconnected { normal_target, .. }, CompletionKind::Return) => {
            (*normal_target, ControlEdgeKind::Normal)
        }
        (
            ScopeBinding::Disconnected {
                exceptional_target, ..
            },
            CompletionKind::Throw,
        ) => (*exceptional_target, ControlEdgeKind::Exceptional),
        (
            ScopeBinding::Disconnected { control_target, .. },
            CompletionKind::Break | CompletionKind::Yield,
        ) => (*control_target, ControlEdgeKind::Normal),
        (ScopeBinding::Disconnected { control_target, .. }, CompletionKind::Continue) => {
            (*control_target, ControlEdgeKind::LoopBack)
        }
        (ScopeBinding::Function { return_target, .. }, CompletionKind::Return) => {
            (*return_target, ControlEdgeKind::Normal)
        }
        (ScopeBinding::Function { throw_target, .. }, CompletionKind::Throw) => {
            (*throw_target, ControlEdgeKind::Exceptional)
        }
        (ScopeBinding::Handler { entry }, CompletionKind::Throw) => {
            (*entry, ControlEdgeKind::Exceptional)
        }
        (
            ScopeBinding::Yieldable {
                yield_target,
                yield_edge_kind,
            },
            CompletionKind::Yield,
        ) => (*yield_target, *yield_edge_kind),
        (
            ScopeBinding::Loop {
                label: actual,
                break_target,
                break_edge_kind,
                ..
            },
            CompletionKind::Break,
        ) if label_matches(label, actual.as_deref(), true) => (*break_target, *break_edge_kind),
        (
            ScopeBinding::Loop {
                label: actual,
                continue_target,
                continue_edge_kind,
                ..
            },
            CompletionKind::Continue,
        ) if label_matches(label, actual.as_deref(), true) => {
            (*continue_target, *continue_edge_kind)
        }
        (
            ScopeBinding::Breakable {
                label: actual,
                accepts_unlabeled,
                break_target,
                break_edge_kind,
            },
            CompletionKind::Break,
        ) if label_matches(label, actual.as_deref(), *accepts_unlabeled) => {
            (*break_target, *break_edge_kind)
        }
        _ => return None,
    };
    Some(CompletionTarget::new(kind, target, edge))
}

#[doc(hidden)]
pub struct CompletionRequest<'a> {
    pub(crate) kind: CompletionKind,
    pub(crate) label: Option<&'a str>,
}

impl<'a> CompletionRequest<'a> {
    #[doc(hidden)]
    pub const fn new(kind: CompletionKind, label: Option<&'a str>) -> Self {
        Self { kind, label }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[doc(hidden)]
pub struct CompletionTarget {
    kind: CompletionKind,
    #[doc(hidden)]
    pub target: ProgramPointId,
    #[doc(hidden)]
    pub edge_kind: ControlEdgeKind,
}

impl CompletionTarget {
    pub const fn new(
        kind: CompletionKind,
        target: ProgramPointId,
        edge_kind: ControlEdgeKind,
    ) -> Self {
        Self {
            kind,
            target,
            edge_kind,
        }
    }

    #[doc(hidden)]
    pub const fn target(self) -> ProgramPointId {
        self.target
    }

    #[doc(hidden)]
    pub const fn edge_kind(self) -> ControlEdgeKind {
        self.edge_kind
    }
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct CompletionRoute {
    pub destination: CompletionTarget,
    pub segment: CleanupSegment,
    projection: Option<CleanupProjectionId>,
}
impl CompletionRoute {
    pub const fn destination(&self) -> CompletionTarget {
        self.destination
    }
    pub const fn projection(&self) -> Option<CleanupProjectionId> {
        self.projection
    }

    pub fn redirect(&self, target: ProgramPointId, edge_kind: ControlEdgeKind) -> Self {
        Self {
            destination: CompletionTarget::new(self.destination.kind, target, edge_kind),
            ..self.clone()
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CleanupKey {
    cursor: CleanupChainNodeId,
    stop: Option<CleanupChainNodeId>,
    destination: CompletionTarget,
    projection: Option<CleanupProjectionId>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct CleanupPlanKey {
    node: CleanupChainNodeId,
    stop: Option<CleanupChainNodeId>,
    destination: CompletionTarget,
    projection: Option<CleanupProjectionId>,
}

struct PendingCleanupScope {
    head: Option<CleanupChainNodeId>,
    inherited: Option<CleanupChainNodeId>,
    region: Option<CleanupRegionId>,
    started: bool,
    actions: Vec<CleanupActionEntry>,
    owners: Vec<CleanupOwnerEntry>,
}

struct ScopeFrame {
    function_throw_target: Option<ProgramPointId>,
    parent: Option<ScopeFrameId>,
    binding: ScopeBinding,
    targets: [Option<(ScopeFrameId, CompletionTarget)>; 6],
    labeled: Option<ScopeFrameId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum DriveError<E> {
    Cancelled,
    ExceededBudget(SemanticBudgetExceeded),
    Step(E),
}

fn label_matches(
    requested: Option<&str>,
    candidate: Option<&str>,
    accepts_unlabeled: bool,
) -> bool {
    requested.map_or(accepts_unlabeled, |label| candidate == Some(label))
}

/// Cancellation and admission are distinct finalization outcomes.
#[derive(Debug)]
#[doc(hidden)]
pub enum FinishError {
    Cancelled,
    ExceededBudget(SemanticBudgetExceeded),
    /// A refused execution-memory reservation: the typed memory stop.
    Memory(MemoryBudgetExceeded),
    IndexOverflow(&'static str),
}
impl From<SemanticBudgetExceeded> for FinishError {
    fn from(error: SemanticBudgetExceeded) -> Self {
        Self::ExceededBudget(error)
    }
}
impl From<BuilderAdmissionError> for FinishError {
    fn from(error: BuilderAdmissionError) -> Self {
        match error {
            BuilderAdmissionError::Rows(exceeded) => Self::ExceededBudget(exceeded),
            BuilderAdmissionError::Memory(memory) => Self::Memory(memory),
            BuilderAdmissionError::IndexOverflow(kind) => Self::IndexOverflow(kind),
        }
    }
}

/// The two construction reservations finalization charges, plus what it
/// needs to record a memory stop and publish the construction peak.
struct FinalizationMemory<'a> {
    scratch: &'a mut ConstructionReservation,
    parts: &'a mut ConstructionReservation,
}

impl FinalizationMemory<'_> {
    fn grow_scratch(&mut self, bytes: u64) -> Result<(), BuilderAdmissionError> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        if bytes == 0 {
            return Ok(());
        }
        self.scratch.reserve(bytes).map_err(|error| {
            let failure = BuilderAdmissionError::Memory(error);
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            failure
        })?;
        Ok(())
    }

    fn grow_parts(&mut self, bytes: u64) -> Result<(), BuilderAdmissionError> {
        let bytes = usize::try_from(bytes).unwrap_or(usize::MAX);
        if bytes == 0 {
            return Ok(());
        }
        self.parts.reserve(bytes).map_err(|error| {
            let failure = BuilderAdmissionError::Memory(error);
            // dual-write: failure
            brokk_bifrost_core::analyzer::carried_context::mark_budget_refusal();
            failure
        })?;
        Ok(())
    }
}

fn derive_blocks(
    pending: &[PendingPoint],
    rich_edges: &[ControlEdge],
    budget: &SemanticBudget,
    base_work: SemanticWork,
    cancellation: &crate::analyzer::semantic::CancellationToken,
    memory: &mut FinalizationMemory<'_>,
) -> Result<(Vec<BasicBlock>, Vec<ProgramPoint>, SemanticWork), FinishError> {
    if cancellation.is_cancelled() {
        return Err(FinishError::Cancelled);
    }
    let point_count = pending.len();
    // Admit the adjacency skeleton, its edge entries, the dedup set, the
    // barrier flags, the assignment vector and the member-collection bound
    // before any of them is allocated (#9440 M1).
    memory.grow_scratch(construction_memory::capacity_bytes(
        std::mem::size_of::<Vec<(ProgramPointId, ControlEdgeKind)>>(),
        point_count.saturating_mul(2),
    ))?;
    memory.grow_scratch(
        construction_memory::capacity_bytes(
            std::mem::size_of::<(ProgramPointId, ControlEdgeKind)>(),
            rich_edges.len().saturating_mul(2),
        )
        .saturating_add(construction_memory::capacity_bytes(
            std::mem::size_of::<(ProgramPointId, ProgramPointId, ControlEdgeKind)>(),
            rich_edges.len(),
        ))
        .saturating_add(construction_memory::capacity_bytes(
            std::mem::size_of::<bool>(),
            point_count,
        ))
        .saturating_add(construction_memory::capacity_bytes(
            std::mem::size_of::<Option<BlockId>>(),
            point_count,
        ))
        .saturating_add(construction_memory::capacity_bytes(
            std::mem::size_of::<ProgramPointId>(),
            point_count,
        )),
    )?;
    let mut outgoing = vec![Vec::new(); point_count];
    let mut incoming = vec![Vec::new(); point_count];
    let mut logical = HashSet::default();
    for edge in rich_edges {
        if cancellation.is_cancelled() {
            return Err(FinishError::Cancelled);
        }
        let arc = (edge.source_point, edge.target_point, edge.kind);
        if logical.insert(arc)
            && edge.source_point.index() < point_count
            && edge.target_point.index() < point_count
        {
            outgoing[edge.source_point.index()].push((edge.target_point, edge.kind));
            incoming[edge.target_point.index()].push((edge.source_point, edge.kind));
        }
    }

    let barriers = pending
        .iter()
        .map(|point| {
            if cancellation.is_cancelled() {
                return Err(FinishError::Cancelled);
            }
            for event in &point.events {
                if cancellation.is_cancelled() {
                    return Err(FinishError::Cancelled);
                }
                if is_block_barrier(&event.effect) {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut assignments = vec![None; point_count];
    let mut blocks = Vec::new();
    let mut derived_work = SemanticWork::default();

    for start in 0..point_count {
        if cancellation.is_cancelled() {
            return Err(FinishError::Cancelled);
        }
        if assignments[start].is_some() {
            continue;
        }
        let candidate = derived_work.conservative_add(SemanticWork {
            blocks: 1,
            ..SemanticWork::default()
        });
        budget.check_admission(base_work.conservative_add(candidate))?;
        memory.grow_parts(construction_memory::parts_census_bytes(SemanticWork {
            blocks: 1,
            ..SemanticWork::default()
        }))?;
        derived_work = candidate;
        let block_id = BlockId::try_from_index(blocks.len())
            .expect("block count cannot exceed program-point count");
        let mut members = Vec::new();
        let mut cursor = ProgramPointId::try_from_index(start).expect("point IDs already fit");
        loop {
            if cancellation.is_cancelled() {
                return Err(FinishError::Cancelled);
            }
            if assignments[cursor.index()].replace(block_id).is_some() {
                break;
            }
            let candidate = derived_work.conservative_add(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            });
            budget.check_admission(base_work.conservative_add(candidate))?;
            memory.grow_parts(construction_memory::parts_census_bytes(SemanticWork {
                nested_entries: 1,
                ..SemanticWork::default()
            }))?;
            derived_work = candidate;
            members.push(cursor);
            if barriers[cursor.index()] || outgoing[cursor.index()].len() != 1 {
                break;
            }
            let (target, kind) = outgoing[cursor.index()][0];
            if kind != ControlEdgeKind::Normal
                || incoming[target.index()].len() != 1
                || assignments[target.index()].is_some()
            {
                break;
            }
            cursor = target;
        }
        let first = &pending[members[0].index()];
        blocks.push(BasicBlock {
            id: block_id,
            points: members.into_boxed_slice(),
            source: first.source,
            evidence: first.evidence,
        });
    }

    let points = pending
        .iter()
        .enumerate()
        .map(|(index, pending)| {
            if cancellation.is_cancelled() {
                return Err(FinishError::Cancelled);
            }
            let mut events = Vec::with_capacity(pending.events.len());
            for event in &pending.events {
                if cancellation.is_cancelled() {
                    return Err(FinishError::Cancelled);
                }
                events.push(event.clone());
            }
            Ok(ProgramPoint {
                id: ProgramPointId::try_from_index(index).expect("pending point ID already fit"),
                block: assignments[index].expect("every dense point is assigned to a block"),
                events: events.into_boxed_slice(),
                source: pending.source,
                evidence: pending.evidence,
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((blocks, points, derived_work))
}

fn is_block_barrier(effect: &crate::analyzer::semantic::SemanticEffect) -> bool {
    matches!(
        effect,
        crate::analyzer::semantic::SemanticEffect::NormalExit
            | crate::analyzer::semantic::SemanticEffect::ExceptionalExit
            | crate::analyzer::semantic::SemanticEffect::Invoke { .. }
            | crate::analyzer::semantic::SemanticEffect::ProcedureReturn { .. }
            | crate::analyzer::semantic::SemanticEffect::Throw { .. }
            | crate::analyzer::semantic::SemanticEffect::AsyncSuspend { .. }
    )
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn scope_frame_index_overflow_is_a_typed_stop() {
        assert!(matches!(
            super::ScopeFrameId::try_from_index(u32::MAX as usize + 1),
            Err(super::BuilderAdmissionError::IndexOverflow("scope frame"))
        ));
    }

    use crate::analyzer::semantic::cfg::*;

    use crate::analyzer::semantic::ArgumentDomain;

    use crate::analyzer::semantic::CallArgumentExpansion;

    use crate::analyzer::semantic::CallSiteId;

    use crate::analyzer::semantic::CallableTargetResolution;

    use crate::analyzer::semantic::ControlContinuation;

    use crate::analyzer::semantic::DeclarationLocator;

    use crate::analyzer::semantic::DeclarationSegment;

    use crate::analyzer::semantic::DeclarationSegmentKind;

    use crate::analyzer::semantic::FormalMultiplicity;

    use crate::analyzer::semantic::FormalParameterPassingMode;

    use crate::analyzer::semantic::ProcedureId;

    use crate::analyzer::semantic::ProcedureKind;

    use crate::analyzer::semantic::SemanticBudgetDimension;

    use crate::analyzer::semantic::SemanticCallArgument;

    use crate::analyzer::semantic::SemanticEffect;

    use brokk_bifrost_core::analyzer::model::LanguageDialect as SemanticLanguage;

    use crate::analyzer::semantic::SemanticLocator;

    use crate::analyzer::semantic::SemanticRole;

    use crate::analyzer::semantic::SemanticValueKind;

    use crate::analyzer::semantic::SourceAnchor;

    use crate::analyzer::semantic::SourcePosition;

    use crate::analyzer::semantic::SourceSpan;

    use crate::analyzer::semantic::ValueId;

    use crate::analyzer::semantic::WorkspaceMountId;

    use crate::analyzer::semantic::WorkspaceRelativePath;

    #[derive(Debug, PartialEq, Eq)]
    #[expect(
        clippy::large_enum_variant,
        reason = "short-lived test comparison values; tests match the action by value"
    )]
    enum CleanupRouteOperation {
        Action(ScopeCleanupAction),
        Region { region: CleanupRegionId },
    }
    fn route_operations(
        builder: &ProcedureCfgBuilder,
        route: &CompletionRoute,
    ) -> Vec<CleanupRouteOperation> {
        builder
            .cleanup_entries(route)
            .filter_map(|entry| match entry {
                crate::analyzer::semantic::ir::CleanupRouteEntryRef::Action { entry, .. } => {
                    Some(CleanupRouteOperation::Action(entry.action.clone()))
                }
                crate::analyzer::semantic::ir::CleanupRouteEntryRef::Region { region, .. } => {
                    Some(CleanupRouteOperation::Region { region })
                }
                crate::analyzer::semantic::ir::CleanupRouteEntryRef::Owner(_) => None,
            })
            .collect()
    }

    fn builder_with_budget(budget: &SemanticBudget) -> ProcedureCfgBuilder {
        let start = SourcePosition::new(0, 0, 0);
        let end = SourcePosition::new(1, 0, 1);
        let anchor = SourceAnchor::new(SourceSpan::new(start, end).expect("span"), 0);
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor, 0)
                .expect("segment"),
        ])
        .expect("declaration");
        let locator = SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"cfg-builder-test"),
            WorkspaceRelativePath::new("fixture.ts").expect("path"),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::TypeScript),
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
        ProcedureCfgBuilder::new(parts, budget).expect("builder")
    }

    fn builder() -> ProcedureCfgBuilder {
        builder_with_budget(&SemanticBudget::default())
    }

    #[test]
    fn preparation_and_builder_contribute_to_the_same_live_peak() {
        let budget = SemanticBudget::producer();
        let mut preparation = budget.construction_reservation();
        preparation.reserve(128).unwrap();
        let builder = builder_with_budget(&budget);
        let builder_bytes = builder.scratch_memory.bytes() + builder.parts_memory.bytes();
        assert!(builder_bytes > 0);
        assert_eq!(
            budget.lowering_memory().unwrap().lock().unwrap().peak(),
            128 + builder_bytes
        );
        drop(builder);
        drop(preparation);
    }

    #[test]
    fn point_scratch_growth_is_admitted_before_push() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = builder_with_budget(&budget);
        let before = memory.local_live_bytes();
        builder
            .add_point(Vec::new(), SourceMappingId::new(0), EvidenceId::new(0))
            .unwrap();
        let growth = memory.local_live_bytes() - before;
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before + growth - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = builder_with_budget(&budget);
        assert!(matches!(
            builder.add_point(Vec::new(), SourceMappingId::new(0), EvidenceId::new(0)),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert!(builder.points.is_empty());
        assert!(builder.predecessors.is_empty());
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn gap_index_keeps_each_nested_bucket_charged() {
        use crate::analyzer::semantic::{
            CallTargetDispatch, SemanticCapability, SemanticGap, SemanticGapDischarge,
            SemanticGapId, SemanticGapImpacts, SemanticGapKind, SemanticGapSubject,
        };
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let gap = |index: u32| SemanticGap {
            id: SemanticGapId::new(index),
            point: ProgramPointId::new(index),
            subject: SemanticGapSubject::Point,
            capability: SemanticCapability::Values,
            impacts: SemanticGapImpacts::NONE,
            kind: SemanticGapKind::Unknown,
            budget: None,
            discharge: SemanticGapDischarge::None,
            dispatch: CallTargetDispatch::Unspecified,
            detail: std::sync::Arc::from(""),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        };
        let setup = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            builder.add_gap(gap(0)).unwrap();
            builder.add_gap(gap(1)).unwrap();
            builder
        };
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = setup(&budget);
        let before = memory.local_live_bytes();
        builder.add_gap(gap(2)).unwrap();
        let growth = memory.local_live_bytes() - before;
        let nested: u64 = builder
            .gaps_by_point_capability
            .values()
            .map(|rows| {
                construction_memory::capacity_bytes(std::mem::size_of::<usize>(), rows.capacity())
            })
            .sum();
        assert_eq!(builder.gap_index_bytes, nested);
        assert!(growth > 0);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before + growth - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = setup(&budget);
        assert!(matches!(
            builder.add_gap(gap(2)),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert_eq!(builder.parts.gaps.len(), 2);
        assert_eq!(builder.gaps_by_point_capability.len(), 2);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn merged_gap_detail_growth_is_charged_to_construction_memory() {
        use crate::analyzer::semantic::{
            CallTargetDispatch, SemanticCapability, SemanticGap, SemanticGapDischarge,
            SemanticGapId, SemanticGapImpacts, SemanticGapKind, SemanticGapSubject,
        };
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let gap = |index, kind, detail: &str| SemanticGap {
            id: SemanticGapId::new(index),
            point: ProgramPointId::new(0),
            subject: SemanticGapSubject::Point,
            capability: SemanticCapability::StaticMemory,
            impacts: SemanticGapImpacts::for_gap(
                SemanticCapability::StaticMemory,
                SemanticGapSubject::Point,
            ),
            kind,
            budget: None,
            discharge: SemanticGapDischarge::None,
            dispatch: CallTargetDispatch::Unspecified,
            detail: std::sync::Arc::from(detail),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        };
        let setup = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            builder
                .add_gap(gap(0, SemanticGapKind::Unknown, "first"))
                .unwrap();
            builder
        };
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = setup(&budget);
        let before = memory.local_live_bytes();
        assert_eq!(
            builder
                .recorded_gap(&gap(1, SemanticGapKind::Unsupported, "second"))
                .unwrap(),
            Some(SemanticGapId::new(0))
        );
        let growth = memory.local_live_bytes() - before;
        assert!(growth > 0);
        assert_eq!(builder.parts.gaps.len(), 1);
        assert_eq!(builder.parts.gaps[0].detail.as_ref(), "first; second");
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        // The old retained-only admission fits, but the candidate and joined
        // buffers cannot coexist under this limit.
        let retained_growth =
            construction_memory::hash_growth_bytes(
                std::mem::size_of::<(SemanticGapId, Vec<std::sync::Arc<str>>)>(),
                0,
                0,
                1,
            ) + construction_memory::capacity_bytes(std::mem::size_of::<std::sync::Arc<str>>(), 2)
                + 11
                + "first; second".len() as u64
                - "first".len() as u64;
        let retained_growth = usize::try_from(retained_growth).unwrap();
        assert!(retained_growth < growth);
        let memory = ExecutionMemoryBudget::new(before + retained_growth, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = setup(&budget);
        assert!(matches!(
            builder.recorded_gap(&gap(1, SemanticGapKind::Unsupported, "second")),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert_eq!(builder.parts.gaps.len(), 1);
        assert_eq!(builder.parts.gaps[0].detail.as_ref(), "first");
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        // Repeating a reason the row already carries admits nothing, so it
        // succeeds with no headroom left and only upgrades the kind in place.
        let memory = ExecutionMemoryBudget::new(before + growth, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = setup(&budget);
        assert_eq!(
            builder
                .recorded_gap(&gap(1, SemanticGapKind::Unknown, "second"))
                .unwrap(),
            Some(SemanticGapId::new(0))
        );
        let merged = memory.local_live_bytes();
        for repeat in [
            gap(2, SemanticGapKind::Unsupported, "first"),
            gap(3, SemanticGapKind::Unknown, "second"),
        ] {
            assert_eq!(
                builder.recorded_gap(&repeat).unwrap(),
                Some(SemanticGapId::new(0))
            );
        }
        assert_eq!(memory.local_live_bytes(), merged);
        assert_eq!(builder.parts.gaps.len(), 1);
        assert_eq!(builder.parts.gaps[0].detail.as_ref(), "first; second");
        assert_eq!(builder.parts.gaps[0].kind, SemanticGapKind::Unsupported);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn labeled_scope_admits_its_nested_text_before_retaining_it() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let setup = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            let exit = point(&mut builder, SemanticEffect::NormalExit);
            let root = builder
                .push_scope(
                    None,
                    ScopeBinding::Function {
                        return_target: exit,
                        throw_target: exit,
                    },
                )
                .unwrap();
            (builder, root, exit)
        };
        let label = "x".repeat(8192).into_boxed_str();
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, root, exit) = setup(&budget);
        let before = memory.local_live_bytes();
        builder
            .push_scope(
                Some(root),
                ScopeBinding::Breakable {
                    label: Some(label.clone()),
                    accepts_unlabeled: false,
                    break_target: exit,
                    break_edge_kind: ControlEdgeKind::Normal,
                },
            )
            .unwrap();
        let growth = memory.local_live_bytes() - before;
        assert!(growth >= construction_memory::capacity_bytes(1, label.len()) as usize);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before + growth - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, root, exit) = setup(&budget);
        assert!(matches!(
            builder.push_scope(
                Some(root),
                ScopeBinding::Breakable {
                    label: Some(label),
                    accepts_unlabeled: false,
                    break_target: exit,
                    break_edge_kind: ControlEdgeKind::Normal,
                }
            ),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert_eq!(builder.scopes.len(), 1);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn provenance_refusal_precedes_row_allocation() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = builder_with_budget(&budget);
        let locator = builder.parts.locator.clone();
        let before = memory.local_live_bytes();
        builder
            .initialize_provenance(&locator, None, SourceMappingId::new(0), EvidenceId::new(0))
            .unwrap();
        let growth = memory.local_live_bytes() - before;
        assert!(growth > 0);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before + growth - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = builder_with_budget(&budget);
        let locator = builder.parts.locator.clone();
        assert!(matches!(
            builder.initialize_provenance(
                &locator,
                None,
                SourceMappingId::new(0),
                EvidenceId::new(0)
            ),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert!(builder.parts.source_mappings.is_empty());
        assert!(builder.parts.evidence_rows.is_empty());
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn walked_gap_nodes_are_admitted_before_hash_growth() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let prepare = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            let exit = point(&mut builder, SemanticEffect::NormalExit);
            let root = builder
                .push_scope(
                    None,
                    ScopeBinding::Function {
                        return_target: exit,
                        throw_target: exit,
                    },
                )
                .unwrap();
            let mut scope = root;
            for index in 0..12 {
                scope = builder
                    .push_scope(
                        Some(scope),
                        ScopeBinding::Cleanup {
                            region: CleanupRegionId::new(index),
                        },
                    )
                    .unwrap();
            }
            let segment = builder.capture_cleanup_segment(scope, Some(root)).unwrap();
            builder.reconcile_scratch().unwrap();
            (builder, segment, exit)
        };
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, segment, exit) = prepare(&budget);
        let before = memory.local_live_bytes();
        builder.cleanup_gap_exit_segment(segment, exit).unwrap();
        let growth = memory.local_live_bytes() - before;
        assert!(growth > 0);
        assert_eq!(builder.gap_exit_nodes.len(), 12);
        assert!(builder.gap_exit_owners.is_empty());
        assert!(builder.scratch_memory.bytes() as u64 >= builder.scratch_live_bytes());
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before + growth - 1, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, segment, exit) = prepare(&budget);
        assert!(matches!(
            builder.cleanup_gap_exit_segment(segment, exit),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert!(builder.gap_exit_nodes.is_empty());
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn cleanup_gap_projection_refuses_before_staging_nodes() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let prepare = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            let exit = point(&mut builder, SemanticEffect::NormalExit);
            let root = builder
                .push_scope(
                    None,
                    ScopeBinding::Function {
                        return_target: exit,
                        throw_target: exit,
                    },
                )
                .unwrap();
            let mut scope = root;
            for index in 0..12 {
                scope = builder
                    .push_scope(
                        Some(scope),
                        ScopeBinding::Cleanup {
                            region: CleanupRegionId::new(index),
                        },
                    )
                    .unwrap();
            }
            let segment = builder.capture_cleanup_segment(scope, Some(root)).unwrap();
            builder.reconcile_scratch().unwrap();
            (builder, segment)
        };
        let calibration = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(calibration.clone());
        let (mut builder, segment) = prepare(&budget);
        let before = calibration.local_live_bytes();
        builder
            .filter_cleanup_gap_segment(segment, true, |_| true)
            .unwrap();
        assert!(calibration.local_peak_bytes() > before);
        assert_eq!(builder.gap_base_projections.len(), 12);
        drop(builder);
        assert_eq!(calibration.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, segment) = prepare(&budget);
        assert!(matches!(
            builder.filter_cleanup_gap_segment(segment, true, |_| true),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert!(builder.gap_base_projections.is_empty());
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn cleanup_canonicalization_refuses_before_interning() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let prepare = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            let exit = point(&mut builder, SemanticEffect::NormalExit);
            let root = builder
                .push_scope(
                    None,
                    ScopeBinding::Function {
                        return_target: exit,
                        throw_target: exit,
                    },
                )
                .unwrap();
            let scope = builder
                .push_scope(
                    Some(root),
                    ScopeBinding::Cleanup {
                        region: CleanupRegionId::new(0),
                    },
                )
                .unwrap();
            (builder, root, scope)
        };
        let calibration = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(calibration.clone());
        let (mut builder, root, scope) = prepare(&budget);
        let before = calibration.local_live_bytes();
        builder.capture_cleanup_segment(scope, Some(root)).unwrap();
        assert!(calibration.local_live_bytes() > before);
        assert_eq!(builder.cleanup_chains.node_count(), 1);
        drop(builder);
        assert_eq!(calibration.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, root, scope) = prepare(&budget);
        assert!(matches!(
            builder.capture_cleanup_segment(scope, Some(root)),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert_eq!(builder.cleanup_chains.node_count(), 0);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn cancellation_projection_refuses_before_selecting_actions() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let prepare = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            let exit = point(&mut builder, SemanticEffect::NormalExit);
            let root = builder
                .push_scope(
                    None,
                    ScopeBinding::Function {
                        return_target: exit,
                        throw_target: exit,
                    },
                )
                .unwrap();
            let scope = builder
                .push_scope(
                    Some(root),
                    ScopeBinding::Cleanup {
                        region: CleanupRegionId::new(0),
                    },
                )
                .unwrap();
            let place = SemanticPlace::MemoryLocation(MemoryLocationId::new(0));
            builder
                .register_scope_cleanup_action(
                    scope,
                    ScopeCleanupAction::ScopeEnd {
                        place: place.clone(),
                        source: SourceMappingId::new(0),
                        evidence: EvidenceId::new(0),
                    },
                )
                .unwrap();
            builder.capture_cleanup_segment(scope, Some(root)).unwrap();
            (builder, scope, exit, place)
        };
        let calibration = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(calibration.clone());
        let (mut builder, scope, exit, place) = prepare(&budget);
        let before = calibration.local_live_bytes();
        assert!(
            builder
                .resolve_cancellation(scope, exit, &[place])
                .unwrap()
                .is_some()
        );
        assert!(calibration.local_live_bytes() > before);
        assert!(builder.cleanup_chains.projection_entries() > 0);
        drop(builder);
        assert_eq!(calibration.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let (mut builder, scope, exit, place) = prepare(&budget);
        assert!(matches!(
            builder.resolve_cancellation(scope, exit, &[place]),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert_eq!(builder.cleanup_chains.projection_entries(), 0);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn cleanup_membership_finalization_is_admitted_before_allocation() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let prepare = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            let exit = point(&mut builder, SemanticEffect::NormalExit);
            let root = builder
                .push_scope(
                    None,
                    ScopeBinding::Function {
                        return_target: exit,
                        throw_target: exit,
                    },
                )
                .unwrap();
            let scope = builder
                .push_scope(
                    Some(root),
                    ScopeBinding::Cleanup {
                        region: CleanupRegionId::new(0),
                    },
                )
                .unwrap();
            builder.capture_cleanup_segment(scope, Some(root)).unwrap();
            builder
        };
        let calibration = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(calibration.clone());
        let mut builder = prepare(&budget);
        let before = calibration.local_live_bytes();
        let scratch = builder.reserve_cleanup_finalization().unwrap();
        assert!(calibration.local_live_bytes() > before);
        drop(scratch);
        drop(builder);
        assert_eq!(calibration.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = prepare(&budget);
        assert!(matches!(
            builder.reserve_cleanup_finalization(),
            Err(BuilderAdmissionError::Memory(_))
        ));
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#9440: cleanup scratch was reused for later live builder allocations"
    )]
    fn cleanup_scratch_remains_reserved_when_scopes_grow() {
        let mut builder = builder();
        let scope = builder
            .push_scope(
                None,
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(0),
                },
            )
            .unwrap();
        builder.capture_local_cleanup_segment(scope).unwrap();
        assert!(builder.extra_scratch_bytes > 0);
        for index in 1..101 {
            builder
                .push_scope(
                    Some(scope),
                    ScopeBinding::Cleanup {
                        region: CleanupRegionId::new(index),
                    },
                )
                .unwrap();
        }
        assert!(builder.scratch_memory.bytes() as u64 >= builder.scratch_live_bytes());
    }

    #[test]
    fn final_cleanup_census_does_not_readmit_interned_node_bytes() {
        let mut builder = builder();
        let scope = builder
            .push_scope(
                None,
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(0),
                },
            )
            .unwrap();
        builder.capture_local_cleanup_segment(scope).unwrap();
        assert_eq!(builder.cleanup_chains.node_count(), 1);
        let parts_before = builder.parts_memory.bytes();
        let rows_before = builder.prospective_work.nested_entries;
        builder.record_cleanup_census().unwrap();
        assert_eq!(builder.parts_memory.bytes(), parts_before);
        assert_eq!(builder.prospective_work.nested_entries, rows_before + 1);
    }

    #[test]
    fn finalization_refusal_and_unwind_release_construction_bytes() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let populate = |budget: &SemanticBudget| {
            let mut builder = builder_with_budget(budget);
            for effect in [
                SemanticEffect::Entry,
                SemanticEffect::NormalExit,
                SemanticEffect::ExceptionalExit,
            ] {
                point(&mut builder, effect);
            }
            builder.reconcile_scratch().unwrap();
            builder
        };
        let calibration = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(calibration.clone());
        let builder = populate(&budget);
        let before_finish = calibration.local_live_bytes();
        assert!(before_finish > 0);
        drop(builder);
        assert_eq!(calibration.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::new(before_finish, None);
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let builder = populate(&budget);
        assert_eq!(memory.local_live_bytes(), before_finish);
        assert!(matches!(
            builder
                .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default()),
            Err(FinishError::Memory(_))
        ));
        assert_eq!(memory.local_live_bytes(), 0);

        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _builder = populate(&budget);
            panic!("injected unwind");
        }));
        assert!(result.is_err());
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn scope_growth_is_admitted_before_allocating_and_releases_on_refusal() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let memory = ExecutionMemoryBudget::unlimited();
        let budget = SemanticBudget::producer().with_execution_memory(memory.clone());
        let mut builder = builder_with_budget(&budget);
        let initial = memory.local_live_bytes();
        let mut parent = None;
        for _ in 0..40 {
            let scope = builder
                .push_scope(
                    parent,
                    ScopeBinding::Function {
                        return_target: ProgramPointId::new(0),
                        throw_target: ProgramPointId::new(0),
                    },
                )
                .unwrap();
            assert!(builder.scratch_memory.bytes() as u64 >= builder.scratch_live_bytes());
            parent = Some(scope);
        }
        let first_growth = {
            let one_memory = ExecutionMemoryBudget::unlimited();
            let one_budget = SemanticBudget::producer().with_execution_memory(one_memory.clone());
            let mut one = builder_with_budget(&one_budget);
            let before = one_memory.local_live_bytes();
            one.push_scope(
                None,
                ScopeBinding::Function {
                    return_target: ProgramPointId::new(0),
                    throw_target: ProgramPointId::new(0),
                },
            )
            .unwrap();
            one_memory.local_live_bytes() - before
        };
        assert!(first_growth > 0);
        drop(builder);
        assert_eq!(memory.local_live_bytes(), 0);
        let tight = ExecutionMemoryBudget::new(initial + first_growth - 1, None);
        let tight_budget = SemanticBudget::producer().with_execution_memory(tight.clone());
        let mut refused = builder_with_budget(&tight_budget);
        assert!(matches!(
            refused.push_scope(
                None,
                ScopeBinding::Function {
                    return_target: ProgramPointId::new(0),
                    throw_target: ProgramPointId::new(0),
                }
            ),
            Err(BuilderAdmissionError::Memory(_))
        ));
        assert!(refused.scopes.is_empty());
        assert!(refused.cleanup_scopes.is_empty());
        drop(refused);
        assert_eq!(tight.local_live_bytes(), 0);
    }

    #[test]
    fn cleanup_captures_keep_prior_chunks_and_anchor_offsets() {
        let mut builder = builder();
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let point = builder
            .add_point(Vec::new(), source, evidence)
            .expect("point");
        let scope = builder
            .push_scope(
                None,
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(0),
                },
            )
            .expect("scope admission");
        let first = ScopeCleanupAction::ScopeEnd {
            place: SemanticPlace::MemoryLocation(MemoryLocationId::new(3)),
            source,
            evidence,
        };
        builder
            .register_scope_cleanup_action(scope, first.clone())
            .expect("first action");
        let before = builder.capture_local_cleanup_segment(scope).unwrap();
        let child = builder
            .push_scope(Some(scope), ScopeBinding::Handler { entry: point })
            .expect("scope admission");
        assert_eq!(
            before,
            builder.capture_cleanup_segment(child, None).unwrap()
        );
        let second = ScopeCleanupAction::ScopeEnd {
            place: SemanticPlace::MemoryLocation(MemoryLocationId::new(8)),
            source,
            evidence,
        };
        builder
            .register_scope_cleanup_action(scope, second.clone())
            .expect("second action");
        let after = builder.capture_local_cleanup_segment(scope).unwrap();
        assert_ne!(before.head, after.head);
        let destination =
            CompletionTarget::new(CompletionKind::Normal, point, ControlEdgeKind::Normal);
        builder
            .append_cleanup_anchor(
                point,
                before,
                destination,
                CleanupAnchorPurpose::Completion,
                None,
            )
            .expect("first anchor");
        builder
            .emit_cleanup_action_fact(point, &first)
            .expect("direct fact");
        builder
            .append_cleanup_anchor(
                point,
                after,
                destination,
                CleanupAnchorPurpose::Completion,
                None,
            )
            .expect("second anchor");
        let (parts, _) = builder
            .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default())
            .expect("freeze");
        assert_eq!(parts.cleanup_chains.nodes().len(), 2);
        let actions = |segment| {
            parts
                .cleanup_chains
                .actions(segment)
                .map(|entry| &entry.action)
                .collect::<Vec<_>>()
        };
        assert_eq!(actions(before), vec![&first]);
        assert_eq!(actions(after), vec![&first, &second]);
        assert_eq!(
            parts.cleanup_chains.regions(after).collect::<Vec<_>>(),
            vec![CleanupRegionId::new(0)]
        );
        assert_eq!(parts.cleanup_chains.anchors()[0].scope_end_offset, 0);
        assert_eq!(parts.cleanup_chains.anchors()[1].scope_end_offset, 1);
    }

    fn builder_with_owned_text_limit(limit: usize) -> ProcedureCfgBuilder {
        let mut limits = SemanticBudget::default().limits();
        limits.owned_text_bytes = limit;
        let budget = SemanticBudget::new(limits).expect("positive builder limits");
        builder_with_budget(&budget)
    }

    fn point(builder: &mut ProcedureCfgBuilder, effect: SemanticEffect) -> ProgramPointId {
        builder
            .add_point(
                vec![SemanticEvent::new(
                    effect,
                    SourceMappingId::new(0),
                    EvidenceId::new(0),
                )],
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("point")
    }

    #[test]
    fn cleanup_routes_preserve_action_order_and_filter_cancellation_by_live_place() {
        let mut builder = builder();
        let normal_exit = point(&mut builder, SemanticEffect::NormalExit);
        let exceptional_exit = point(&mut builder, SemanticEffect::ExceptionalExit);
        let function = builder
            .push_scope(
                None,
                ScopeBinding::Function {
                    return_target: normal_exit,
                    throw_target: exceptional_exit,
                },
            )
            .expect("scope admission");
        let region = CleanupRegionId::new(0);
        let cleanup = builder
            .push_scope(Some(function), ScopeBinding::Cleanup { region })
            .expect("scope admission");
        let local = SemanticPlace::MemoryLocation(MemoryLocationId::new(3));
        let retained = SemanticPlace::MemoryLocation(MemoryLocationId::new(8));
        for action in [
            ScopeCleanupAction::Drop {
                place: local.clone(),
                behavior: DropBehavior::Trivial,
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            },
            ScopeCleanupAction::ScopeEnd {
                place: local.clone(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            },
            ScopeCleanupAction::Drop {
                place: retained.clone(),
                behavior: DropBehavior::Trivial,
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            },
            ScopeCleanupAction::ScopeEnd {
                place: retained.clone(),
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            },
        ] {
            builder
                .register_scope_cleanup_action(cleanup, action)
                .expect("cleanup action fits the procedure budget");
        }

        let return_route = builder
            .resolve_completion(
                cleanup,
                &CompletionRequest::new(CompletionKind::Return, None),
            )
            .unwrap()
            .expect("return crosses the cleanup scope");
        assert_eq!(
            builder.cleanup_regions(&return_route).collect::<Vec<_>>(),
            &[region]
        );
        assert!(matches!(
            route_operations(&builder, &return_route).as_slice(),
            [
                CleanupRouteOperation::Action(ScopeCleanupAction::Drop { place: first, .. }),
                CleanupRouteOperation::Action(ScopeCleanupAction::ScopeEnd { place: second, .. }),
                CleanupRouteOperation::Action(ScopeCleanupAction::Drop { place: third, .. }),
                CleanupRouteOperation::Action(ScopeCleanupAction::ScopeEnd { place: fourth, .. }),
                CleanupRouteOperation::Region { region: actual, .. }
            ] if first == &local && second == &local && third == &retained && fourth == &retained && actual == &region
        ));

        let normal_route = builder
            .normal_cleanup_completion(region, normal_exit)
            .unwrap();
        assert_eq!(
            route_operations(&builder, &normal_route).as_slice(),
            route_operations(&builder, &return_route).as_slice()
        );

        let cancellation = builder
            .resolve_cancellation(cleanup, exceptional_exit, std::slice::from_ref(&retained))
            .unwrap()
            .expect("cancellation reaches the function boundary");
        assert_eq!(
            cancellation.destination().edge_kind(),
            ControlEdgeKind::Exceptional
        );
        assert!(matches!(
            route_operations(&builder, &cancellation).as_slice(),
            [
                CleanupRouteOperation::Action(ScopeCleanupAction::Drop { place, .. }),
                CleanupRouteOperation::Action(ScopeCleanupAction::ScopeEnd { place: ended, .. }),
                CleanupRouteOperation::Region { .. }
            ] if place == &retained && ended == &retained
        ));
    }

    #[test]
    fn cleanup_specialization_reuse_ignores_route_local_region_indices() {
        let mut builder = builder();
        let normal_exit = point(&mut builder, SemanticEffect::NormalExit);
        let exceptional_exit = point(&mut builder, SemanticEffect::ExceptionalExit);
        let function = builder
            .push_scope(
                None,
                ScopeBinding::Function {
                    return_target: normal_exit,
                    throw_target: exceptional_exit,
                },
            )
            .expect("scope admission");
        let outer = builder
            .push_scope(
                Some(function),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(9),
                },
            )
            .expect("scope admission");
        let shared = builder
            .push_scope(
                Some(outer),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(4),
                },
            )
            .expect("scope admission");
        let route_without_extra_scope = builder
            .resolve_completion(
                shared,
                &CompletionRequest::new(CompletionKind::Return, None),
            )
            .unwrap()
            .expect("return resolves through shared cleanup");
        let inner = builder
            .push_scope(
                Some(shared),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(2),
                },
            )
            .expect("scope admission");
        let route_with_extra_scope = builder
            .resolve_completion(inner, &CompletionRequest::new(CompletionKind::Return, None))
            .unwrap()
            .expect("nested return resolves through shared cleanup");

        let (first, first_created) = builder
            .cleanup_specialization(
                &route_without_extra_scope,
                route_without_extra_scope.segment.head.expect("region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("first shared cleanup specialization");
        let (second, second_created) = builder
            .cleanup_specialization(
                &route_with_extra_scope,
                route_without_extra_scope
                    .segment
                    .head
                    .expect("shared region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("second shared cleanup specialization");
        assert!(first_created);
        assert!(!second_created);
        assert_eq!(first, second);
    }

    #[test]
    fn iterative_driver_handles_deep_work_without_recursion() {
        let mut builder = builder();
        builder
            .drive_iteratively(
                100_000_usize,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
                |_builder, depth, work| {
                    if depth > 0 {
                        work.push(depth - 1);
                    }
                    Ok::<_, ()>(())
                },
            )
            .expect("deep iterative chain");
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#22065: the CFG builder retained constant strings without charging their UTF-8 bytes"
    )]
    fn builder_budget_charges_owned_value_kind_and_rest_domain_text() {
        let baseline = builder().prospective_work().owned_text_bytes;
        for (kind, text_bytes) in [
            (
                SemanticValueKind::ConstantString("a\u{1f600}".into()),
                "a\u{1f600}".len(),
            ),
            (
                SemanticValueKind::LanguageDefined("language-value".into()),
                "language-value".len(),
            ),
            (
                SemanticValueKind::Parameter {
                    ordinal: 0,
                    multiplicity: FormalMultiplicity::Rest(ArgumentDomain::LanguageDefined(
                        "language-rest".into(),
                    )),
                    name: None,
                    passing_mode: FormalParameterPassingMode::PositionalOrNamed,
                },
                "language-rest".len(),
            ),
            (
                SemanticValueKind::Parameter {
                    ordinal: 0,
                    multiplicity: FormalMultiplicity::One,
                    name: Some("parameter-name".into()),
                    passing_mode: FormalParameterPassingMode::NamedOnly,
                },
                "parameter-name".len(),
            ),
        ] {
            let value = SemanticValue {
                actual_borrow: Default::default(),
                static_type_origin: None,
                static_type_class: Default::default(),
                id: ValueId::new(0),
                kind,
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            };
            let mut exact = builder_with_owned_text_limit(baseline + text_bytes);
            exact.add_value(value.clone()).expect("exact text budget");
            assert_eq!(
                exact.prospective_work().owned_text_bytes,
                baseline + text_bytes
            );

            let limit = baseline + text_bytes - 1;
            let mut builder = builder_with_owned_text_limit(limit);
            let before = builder.prospective_work();
            let error = builder
                .add_value(value)
                .expect_err("owned value text must be checked before retention");

            let BuilderAdmissionError::Rows(error) = error else {
                panic!("expected row budget refusal")
            };
            assert_eq!(error.dimension(), SemanticBudgetDimension::OwnedTextBytes);
            assert_eq!(error.limit(), limit);
            assert_eq!(error.attempted(), baseline + text_bytes);
            assert_eq!(builder.prospective_work(), before);
        }
    }

    #[test]
    fn builder_budget_charges_owned_direct_and_spread_argument_domain_text() {
        let baseline = builder().prospective_work().owned_text_bytes;
        for (expansion, keyword, text_bytes) in [
            (
                CallArgumentExpansion::Direct(ArgumentDomain::LanguageDefined(
                    "direct-domain".into(),
                )),
                None,
                "direct-domain".len(),
            ),
            (
                CallArgumentExpansion::Spread(ArgumentDomain::LanguageDefined(
                    "spread-domain".into(),
                )),
                None,
                "spread-domain".len(),
            ),
            (
                CallArgumentExpansion::Direct(ArgumentDomain::Keyword),
                Some(Box::<str>::from("keyword-name")),
                "keyword-name".len(),
            ),
        ] {
            let limit = baseline + text_bytes - 1;
            let mut builder = builder_with_owned_text_limit(limit);
            let before = builder.prospective_work();
            let error = builder
                .add_call_site(SemanticCallSite {
                    id: CallSiteId::new(0),
                    point: ProgramPointId::new(0),
                    invocation_mode: crate::analyzer::semantic::CallInvocationMode::Ordinary,
                    execution_timing: crate::analyzer::semantic::ExecutionTiming::SameEvaluation,
                    callee: ValueId::new(0),
                    receiver: None,
                    member_selection: None,
                    arguments: Box::new([SemanticCallArgument {
                        value: ValueId::new(1),
                        expansion,
                        keyword,
                    }]),
                    normal_results: Box::new([]),
                    result: None,
                    thrown: None,
                    declared_targets: CallableTargetResolution::Unknown,
                    target_evidence: EvidenceId::new(0),
                    normal_continuation: ControlContinuation::Unknown,
                    exceptional_continuation: ControlContinuation::Unknown,
                    source: SourceMappingId::new(0),
                    evidence: EvidenceId::new(0),
                })
                .expect_err("owned argument-domain text must be checked before retention");

            let BuilderAdmissionError::Rows(error) = error else {
                panic!("expected row budget refusal")
            };
            assert_eq!(error.dimension(), SemanticBudgetDimension::OwnedTextBytes);
            assert_eq!(error.limit(), limit);
            assert_eq!(error.attempted(), baseline + text_bytes);
            assert_eq!(builder.prospective_work(), before);
        }
    }

    #[test]
    fn unlabeled_break_skips_a_labeled_block_and_targets_the_enclosing_loop() {
        let mut builder = builder();
        let loop_break = point(&mut builder, SemanticEffect::Entry);
        let loop_continue = point(&mut builder, SemanticEffect::Entry);
        let block_break = point(&mut builder, SemanticEffect::Entry);
        let loop_scope = builder
            .push_scope(
                None,
                ScopeBinding::Loop {
                    label: Some("outer".into()),
                    break_target: loop_break,
                    break_edge_kind: ControlEdgeKind::Normal,
                    continue_target: loop_continue,
                    continue_edge_kind: ControlEdgeKind::LoopBack,
                },
            )
            .expect("scope admission");
        let block_scope = builder
            .push_scope(
                Some(loop_scope),
                ScopeBinding::Breakable {
                    label: Some("block".into()),
                    accepts_unlabeled: false,
                    break_target: block_break,
                    break_edge_kind: ControlEdgeKind::Normal,
                },
            )
            .expect("scope admission");

        let unlabeled = builder
            .resolve_completion(
                block_scope,
                &CompletionRequest::new(CompletionKind::Break, None),
            )
            .unwrap()
            .expect("unlabeled break should resolve to the enclosing loop");
        assert_eq!(unlabeled.destination().target(), loop_break);

        let labeled = builder
            .resolve_completion(
                block_scope,
                &CompletionRequest::new(CompletionKind::Break, Some("block")),
            )
            .unwrap()
            .expect("matching labeled break should resolve to the block merge");
        assert_eq!(labeled.destination().target(), block_break);
    }

    #[test]
    fn yield_bypasses_other_control_scopes_and_routes_through_cleanup_to_switch_merge() {
        let mut builder = builder();
        let normal_exit = point(&mut builder, SemanticEffect::NormalExit);
        let exceptional_exit = point(&mut builder, SemanticEffect::ExceptionalExit);
        let outer_switch_merge = point(&mut builder, SemanticEffect::Entry);
        let switch_merge = point(&mut builder, SemanticEffect::Entry);
        let loop_continue = point(&mut builder, SemanticEffect::Entry);
        let handler_entry = point(&mut builder, SemanticEffect::Entry);
        let function = builder
            .push_scope(
                None,
                ScopeBinding::Function {
                    return_target: normal_exit,
                    throw_target: exceptional_exit,
                },
            )
            .expect("scope admission");
        let outer_yieldable = builder
            .push_scope(
                Some(function),
                ScopeBinding::Yieldable {
                    yield_target: outer_switch_merge,
                    yield_edge_kind: ControlEdgeKind::Normal,
                },
            )
            .expect("scope admission");
        let yieldable = builder
            .push_scope(
                Some(outer_yieldable),
                ScopeBinding::Yieldable {
                    yield_target: switch_merge,
                    yield_edge_kind: ControlEdgeKind::Normal,
                },
            )
            .expect("scope admission");
        let loop_scope = builder
            .push_scope(
                Some(yieldable),
                ScopeBinding::Loop {
                    label: None,
                    break_target: switch_merge,
                    break_edge_kind: ControlEdgeKind::Normal,
                    continue_target: loop_continue,
                    continue_edge_kind: ControlEdgeKind::LoopBack,
                },
            )
            .expect("scope admission");
        let breakable = builder
            .push_scope(
                Some(loop_scope),
                ScopeBinding::Breakable {
                    label: None,
                    accepts_unlabeled: true,
                    break_target: switch_merge,
                    break_edge_kind: ControlEdgeKind::Normal,
                },
            )
            .expect("scope admission");
        let handler = builder
            .push_scope(
                Some(breakable),
                ScopeBinding::Handler {
                    entry: handler_entry,
                },
            )
            .expect("scope admission");
        let cleanup = builder
            .push_scope(
                Some(handler),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(7),
                },
            )
            .expect("scope admission");

        let route = builder
            .resolve_completion(
                cleanup,
                &CompletionRequest::new(CompletionKind::Yield, None),
            )
            .unwrap()
            .expect("yield should resolve to the surrounding switch expression");

        assert_eq!(route.destination().kind, CompletionKind::Yield);
        assert_eq!(route.destination().target(), switch_merge);
        assert_ne!(route.destination().target(), outer_switch_merge);
        assert_ne!(route.destination().target(), normal_exit);
        assert_eq!(route.destination().edge_kind(), ControlEdgeKind::Normal);
        assert_eq!(
            builder.cleanup_regions(&route).collect::<Vec<_>>(),
            &[CleanupRegionId::new(7)]
        );
        let (cleanup_entry, created) = builder
            .cleanup_specialization(
                &route,
                route.segment.head.expect("region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("yield cleanup specialization");
        assert!(created);
        assert_ne!(cleanup_entry, switch_merge);
        assert_ne!(cleanup_entry, normal_exit);
    }

    #[test]
    fn disconnected_scope_intercepts_control_completions_before_live_outer_scopes() {
        let mut builder = builder();
        let live_exit = point(&mut builder, SemanticEffect::NormalExit);
        let dead_normal = point(&mut builder, SemanticEffect::NormalExit);
        let dead_exceptional = point(&mut builder, SemanticEffect::ExceptionalExit);
        let dead_control = point(&mut builder, SemanticEffect::Entry);
        let live_loop = builder
            .push_scope(
                None,
                ScopeBinding::Loop {
                    label: Some("outer".into()),
                    break_target: live_exit,
                    break_edge_kind: ControlEdgeKind::Normal,
                    continue_target: live_exit,
                    continue_edge_kind: ControlEdgeKind::LoopBack,
                },
            )
            .expect("scope admission");
        let disconnected = builder
            .push_scope(
                Some(live_loop),
                ScopeBinding::Disconnected {
                    normal_target: dead_normal,
                    exceptional_target: dead_exceptional,
                    control_target: dead_control,
                },
            )
            .expect("scope admission");

        for (kind, label, edge_kind) in [
            (
                CompletionKind::Break,
                Some("outer"),
                ControlEdgeKind::Normal,
            ),
            (
                CompletionKind::Continue,
                Some("outer"),
                ControlEdgeKind::LoopBack,
            ),
            (CompletionKind::Yield, None, ControlEdgeKind::Normal),
        ] {
            let route = builder
                .resolve_completion(disconnected, &CompletionRequest::new(kind, label))
                .unwrap()
                .expect("disconnected completion should resolve");
            assert_eq!(route.destination().target(), dead_control);
            assert_eq!(route.destination().edge_kind(), edge_kind);
        }
    }

    #[test]
    fn reachability_seal_keeps_dead_topology_but_removes_live_and_exit_reconnections() {
        let mut builder = builder();
        let entry = point(&mut builder, SemanticEffect::Entry);
        let live = point(
            &mut builder,
            SemanticEffect::ProcedureReturn { value: None },
        );
        let dead = point(&mut builder, SemanticEffect::Entry);
        let dead_tail = point(
            &mut builder,
            SemanticEffect::ProcedureReturn { value: None },
        );
        let normal_exit = point(&mut builder, SemanticEffect::NormalExit);
        let exceptional_exit = point(&mut builder, SemanticEffect::ExceptionalExit);
        for (source, target, kind) in [
            (entry, live, ControlEdgeKind::Normal),
            (live, normal_exit, ControlEdgeKind::Normal),
            (dead, dead_tail, ControlEdgeKind::Normal),
            (dead_tail, normal_exit, ControlEdgeKind::Normal),
            (dead_tail, live, ControlEdgeKind::Normal),
            (dead_tail, exceptional_exit, ControlEdgeKind::Exceptional),
        ] {
            builder
                .add_edge(ControlEdge {
                    source_point: source,
                    target_point: target,
                    kind,
                    source: SourceMappingId::new(0),
                    evidence: EvidenceId::new(0),
                })
                .expect("edge");
        }

        builder
            .seal_unreachable_regions(
                entry,
                normal_exit,
                exceptional_exit,
                &brokk_bifrost_core::cancellation::CancellationToken::default(),
            )
            .expect("reachability seal");
        let (parts, work) = builder
            .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default())
            .expect("finish");

        assert_eq!(parts.control_edges.len(), 3);
        assert!(
            parts
                .control_edges
                .iter()
                .any(|edge| { edge.source_point == dead && edge.target_point == dead_tail })
        );
        assert!(!parts.control_edges.iter().any(|edge| {
            edge.source_point == dead_tail
                && matches!(edge.target_point, target if target == normal_exit || target == exceptional_exit || target == live)
        }));
        assert_eq!(work.control_edges, parts.control_edges.len());
    }

    #[test]
    fn derived_blocks_include_disconnected_points_and_ignore_provenance_parallel_edges() {
        let mut builder = builder();
        let entry = point(&mut builder, SemanticEffect::Entry);
        let middle = point(
            &mut builder,
            SemanticEffect::ProcedureReturn { value: None },
        );
        let dead = point(
            &mut builder,
            SemanticEffect::ProcedureReturn { value: None },
        );
        let normal = point(&mut builder, SemanticEffect::NormalExit);
        let exceptional = point(&mut builder, SemanticEffect::ExceptionalExit);
        for evidence in [EvidenceId::new(0), EvidenceId::new(1)] {
            builder
                .add_edge(ControlEdge {
                    source_point: entry,
                    target_point: middle,
                    kind: ControlEdgeKind::Normal,
                    source: SourceMappingId::new(0),
                    evidence,
                })
                .expect("parallel provenance edge");
        }
        builder
            .add_edge(ControlEdge {
                source_point: middle,
                target_point: normal,
                kind: ControlEdgeKind::Normal,
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            })
            .expect("exit edge");
        let work_before_freeze = builder.prospective_work();
        let (parts, frozen_work) = builder
            .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default())
            .expect("finish");

        assert_eq!(parts.points.len(), 5);
        assert!(
            parts
                .blocks
                .iter()
                .any(|block| block.points.contains(&dead))
        );
        assert_eq!(
            parts.points[entry.index()].block,
            parts.points[middle.index()].block
        );
        assert_ne!(
            parts.points[middle.index()].block,
            parts.points[normal.index()].block
        );
        assert_ne!(
            parts.points[normal.index()].block,
            parts.points[exceptional.index()].block
        );
        assert_eq!(frozen_work.blocks, parts.blocks.len());
        assert!(frozen_work.nested_entries > work_before_freeze.nested_entries);
    }

    #[test]
    fn cleanup_specialization_key_keeps_completion_kinds_and_outer_chains_distinct() {
        let mut builder = builder();
        let normal = point(&mut builder, SemanticEffect::NormalExit);
        let exceptional = point(&mut builder, SemanticEffect::ExceptionalExit);
        let function = builder
            .push_scope(
                None,
                ScopeBinding::Function {
                    return_target: normal,
                    throw_target: exceptional,
                },
            )
            .expect("scope admission");
        let yieldable = builder
            .push_scope(
                Some(function),
                ScopeBinding::Yieldable {
                    // Match the function return target deliberately: the cleanup
                    // cache must distinguish these routes by completion kind.
                    yield_target: normal,
                    yield_edge_kind: ControlEdgeKind::Normal,
                },
            )
            .expect("scope admission");
        let outer = builder
            .push_scope(
                Some(yieldable),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(1),
                },
            )
            .expect("scope admission");
        let inner = builder
            .push_scope(
                Some(outer),
                ScopeBinding::Cleanup {
                    region: CleanupRegionId::new(2),
                },
            )
            .expect("scope admission");
        let returning = builder
            .resolve_completion(inner, &CompletionRequest::new(CompletionKind::Return, None))
            .unwrap()
            .expect("return route");
        let throwing = builder
            .resolve_completion(inner, &CompletionRequest::new(CompletionKind::Throw, None))
            .unwrap()
            .expect("throw route");
        let yielding = builder
            .resolve_completion(inner, &CompletionRequest::new(CompletionKind::Yield, None))
            .unwrap()
            .expect("yield route");

        let (return_entry, created) = builder
            .cleanup_specialization(
                &returning,
                returning.segment.head.expect("region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("return cleanup");
        assert!(created);
        let (same_return, created) = builder
            .cleanup_specialization(
                &returning,
                returning.segment.head.expect("region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("same return cleanup");
        assert!(!created);
        assert_eq!(same_return, return_entry);
        let (throw_entry, created) = builder
            .cleanup_specialization(
                &throwing,
                throwing.segment.head.expect("region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("throw cleanup");
        assert!(created);
        assert_ne!(throw_entry, return_entry);
        let (yield_entry, created) = builder
            .cleanup_specialization(
                &yielding,
                yielding.segment.head.expect("region head"),
                SourceMappingId::new(0),
                EvidenceId::new(0),
            )
            .expect("yield cleanup");
        assert!(created);
        assert_ne!(yield_entry, return_entry);
        assert_ne!(yield_entry, throw_entry);
    }

    #[test]
    fn block_derivation_checks_the_budget_before_retaining_each_block() {
        let mut limits = SemanticBudget::default().limits();
        limits.blocks = 2;
        let budget = SemanticBudget::new(limits).expect("positive limits");
        let mut builder = builder_with_budget(&budget);
        point(&mut builder, SemanticEffect::Entry);
        point(&mut builder, SemanticEffect::NormalExit);
        point(&mut builder, SemanticEffect::ExceptionalExit);

        let exceeded = builder
            .finish_with_work(&brokk_bifrost_core::cancellation::CancellationToken::default())
            .expect_err("three disconnected points require three blocks");
        let FinishError::ExceededBudget(exceeded) = exceeded else {
            panic!("unexpected cancellation")
        };
        assert_eq!(exceeded.dimension(), SemanticBudgetDimension::Blocks);
        assert_eq!(exceeded.limit(), 2);
        assert_eq!(exceeded.attempted(), 3);
    }

    fn edge(
        builder: &mut ProcedureCfgBuilder,
        source_point: ProgramPointId,
        target_point: ProgramPointId,
        kind: ControlEdgeKind,
    ) {
        builder
            .add_edge(ControlEdge {
                source_point,
                target_point,
                kind,
                source: SourceMappingId::new(0),
                evidence: EvidenceId::new(0),
            })
            .expect("edge");
    }

    #[test]
    fn sole_predecessor_accepts_the_recorded_edge() {
        let mut builder = builder();
        let source = point(&mut builder, SemanticEffect::Entry);
        let target = point(&mut builder, SemanticEffect::NormalExit);
        edge(
            &mut builder,
            source,
            target,
            ControlEdgeKind::ConditionalTrue,
        );
        builder.assert_sole_predecessor(target, source, ControlEdgeKind::ConditionalTrue);
    }

    #[test]
    #[should_panic(expected = "expected exactly one predecessor")]
    fn sole_predecessor_rejects_a_second_predecessor() {
        let mut builder = builder();
        let first = point(&mut builder, SemanticEffect::Entry);
        let second = point(&mut builder, SemanticEffect::Entry);
        let target = point(&mut builder, SemanticEffect::NormalExit);
        edge(&mut builder, first, target, ControlEdgeKind::Normal);
        edge(&mut builder, second, target, ControlEdgeKind::Normal);
        builder.assert_sole_predecessor(target, first, ControlEdgeKind::Normal);
    }

    #[test]
    #[should_panic(expected = "is not")]
    fn sole_predecessor_rejects_a_wrong_source() {
        let mut builder = builder();
        let source = point(&mut builder, SemanticEffect::Entry);
        let other = point(&mut builder, SemanticEffect::Entry);
        let target = point(&mut builder, SemanticEffect::NormalExit);
        edge(&mut builder, source, target, ControlEdgeKind::Normal);
        builder.assert_sole_predecessor(target, other, ControlEdgeKind::Normal);
    }

    #[test]
    #[should_panic(expected = "wrong kind")]
    fn sole_predecessor_rejects_a_wrong_kind() {
        let mut builder = builder();
        let source = point(&mut builder, SemanticEffect::Entry);
        let target = point(&mut builder, SemanticEffect::NormalExit);
        edge(&mut builder, source, target, ControlEdgeKind::Normal);
        builder.assert_sole_predecessor(target, source, ControlEdgeKind::ConditionalTrue);
    }
}
