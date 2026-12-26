//! Retained byte weight of one procedure's rows, charged by what the rows
//! really allocate.
//!
//! The semantic census (`SemanticWork`) counts rows and nested entries so that
//! budgets can refuse work. It is a row-limit vector, shared with receipts and
//! replay descriptors, and cannot say how many bytes a nested entry holds: a
//! block point is a 4-byte id and a declaration segment is a 56-byte row. The
//! byte weight is therefore computed here, from the retained slices
//! themselves: every separately allocated array costs its element size times
//! its length (its capacity, for the vectors of parts), every owned string its
//! length, each rounded up to what the allocator occupies
//! (`conservative_heap_bytes`), and a row's own inline bytes are the rows'
//! `size_of`.
//!
//! One walk covers both a decoded procedure body and the parts a body is
//! built from, so a prospective estimate and a retained one agree.

use std::collections::HashSet;
use std::mem::{size_of, size_of_val};

use brokk_bifrost_core::allocation_size::conservative_heap_bytes;

use crate::analyzer::semantic::ids::SemanticLocator;
use crate::analyzer::semantic::ir::model::*;
use crate::analyzer::semantic::ir::{CleanupChainNode, CleanupChains};
use crate::analyzer::semantic::{
    ProcedureBody, ProcedureSemanticsParts, ProgramPointSourceSite, SourceSpan,
};

/// Conservative heap bytes of one allocation of `requested` bytes, for the
/// allocators a process may run under (see `conservative_heap_bytes`).
pub(crate) fn heap(requested: usize) -> u64 {
    conservative_heap_bytes(requested) as u64
}

/// One separately allocated array of `rows`, or nothing for an empty one.
pub(crate) fn array<T>(rows: &[T]) -> u64 {
    array_with_capacity::<T>(rows.len())
}

/// The allocation behind a vector, spare capacity included.
fn vec_bytes<T>(rows: &Vec<T>) -> u64 {
    array_with_capacity::<T>(rows.capacity())
}

/// One array allocated for `capacity` rows of `T`.
fn array_with_capacity<T>(capacity: usize) -> u64 {
    if size_of::<T>() == 0 {
        return 0;
    }
    heap(capacity.saturating_mul(size_of::<T>()))
}

/// One owned string, or nothing for an empty one.
pub(crate) fn text(text: &str) -> u64 {
    heap(text.len())
}

/// One owned `String`, by the capacity it keeps.
fn string(owned: &String) -> u64 {
    heap(owned.capacity())
}

/// A row slice and the allocation behind it. A frozen body holds exact boxed
/// slices; the parts a body is built from hold vectors, which may have spare
/// capacity that is retained as well.
#[derive(Clone, Copy)]
struct Rows<'a, T> {
    slice: &'a [T],
    capacity: usize,
}

impl<'a, T> Rows<'a, T> {
    fn exact(slice: &'a [T]) -> Self {
        Self {
            slice,
            capacity: slice.len(),
        }
    }

    fn vec(rows: &'a Vec<T>) -> Self {
        Self {
            slice: rows,
            capacity: rows.capacity(),
        }
    }

    fn bytes(&self) -> u64 {
        array_with_capacity::<T>(self.capacity)
    }
}

/// The shared allocations one weight computation has already charged, by
/// allocation identity.
///
/// Decoded locator paths, declaration segments and gap details are shared
/// `Arc` allocations: every row that names one holds a clone (#16345). The
/// live heap holds one allocation, so a weight charges each identity once and
/// still charges every inline row. The set is local to one walk: a separately
/// charged artifact that can keep an allocation alive alone must charge it
/// too, so sharing is never assumed across weights.
///
/// A base weight walks every body once and needs two values from that walk: the
/// base-wide union (so a path or declaration shared by several bodies is
/// charged once) and each body's standalone weight (stored in the body's memo,
/// because an ownership projection deducts exactly that value from its own
/// charge). `shared` holds the base-wide union and `local` the current body,
/// which `begin_body` clears between bodies.
#[derive(Default)]
pub(crate) struct SharedAllocations {
    shared: HashSet<usize>,
    local: HashSet<usize>,
    visits: Option<AllocationVisits>,
}

#[derive(Default)]
struct AllocationVisits {
    shared: usize,
    local: usize,
    largest_local: usize,
}

/// A charge into the enclosing weight (`shared`) and the current body's
/// standalone weight (`local`).
#[derive(Clone, Copy, Default)]
pub(crate) struct Weight {
    shared: u64,
    local: u64,
}

impl Weight {
    /// The part of this charge that belongs to the enclosing weight's union.
    pub(crate) fn shared(self) -> u64 {
        self.shared
    }

    fn both(bytes: u64) -> Self {
        Self {
            shared: bytes,
            local: bytes,
        }
    }

    fn saturating_add(self, other: Self) -> Self {
        Self {
            shared: self.shared.saturating_add(other.shared),
            local: self.local.saturating_add(other.local),
        }
    }
}

impl SharedAllocations {
    /// Count possible identity insertions without allocating any tables. This
    /// traverses the same row shapes as weighing; repeated identities count
    /// repeatedly, so the resulting admission is a conservative upper bound.
    pub(crate) fn counting() -> Self {
        Self {
            visits: Some(AllocationVisits::default()),
            ..Self::default()
        }
    }

    pub(crate) fn scratch_bytes(&self) -> u64 {
        let visits = self.visits.as_ref().expect("counting allocation visits");
        let table = |count| {
            if count == 0 {
                0
            } else {
                super::construction_memory::hash_growth_bytes(size_of::<usize>(), 0, 0, count)
                    .saturating_add(super::construction_memory::hash_capacity_bytes(
                        size_of::<usize>(),
                        count,
                    ))
            }
        };
        table(visits.shared).saturating_add(table(visits.largest_local.max(visits.local)))
    }

    /// Start one body's standalone weight while keeping the enclosing union.
    /// The previous body's set is dropped rather than cleared: `clear` walks
    /// the whole bucket array, so after one large body every later small body
    /// would pay for the large body's capacity. Dropping a set of plain
    /// integers frees its buckets without visiting them.
    pub(crate) fn begin_body(&mut self) {
        if let Some(visits) = &mut self.visits {
            visits.largest_local = visits.largest_local.max(visits.local);
            visits.local = 0;
        }
        self.local = Default::default();
    }

    /// Charge one shared allocation in both scopes, each only on its first
    /// use. The enclosing weight keeps the union across bodies; the local scope
    /// is the body's own standalone weight.
    fn charge(&mut self, identity: usize, bytes: u64) -> Weight {
        if let Some(visits) = &mut self.visits {
            visits.shared = visits.shared.saturating_add(1);
            visits.local = visits.local.saturating_add(1);
            return Weight::default();
        }
        Weight {
            shared: if self.shared.insert(identity) {
                bytes
            } else {
                0
            },
            local: if self.local.insert(identity) {
                bytes
            } else {
                0
            },
        }
    }
}

/// Shared failure allocation and its separately owned detail and source.
pub(crate) fn semantic_error(
    error: &std::sync::Arc<SemanticIrError>,
    shared: &mut SharedAllocations,
) -> Weight {
    let mut owned = heap(size_of::<SemanticIrError>() + 2 * size_of::<usize>())
        .saturating_add(text(error.detail()));
    if error.source_locator().is_some() {
        owned = owned.saturating_add(heap(size_of::<SemanticLocator>()));
    }
    let mut weight = shared.charge(std::sync::Arc::as_ptr(error) as usize, owned);
    if let Some(source) = error.source_locator() {
        weight = weight.saturating_add(locator(source, shared));
    }
    weight
}

/// A locator's separately allocated pieces: the shared path allocation, the
/// shared declaration allocation and each segment's name. Both shared
/// allocations carry an `Arc` header; charging each use in full over-counts a
/// shared locator, which stays above the live heap. The locator's inline bytes
/// belong to its row.
pub(crate) fn locator(locator: &SemanticLocator, shared: &mut SharedAllocations) -> Weight {
    /// One `Arc<[T]>` allocation: two counters, then one row of `T`.
    fn shared_rows<T>(rows: usize) -> u64 {
        heap(2 * size_of::<usize>() + rows.saturating_mul(size_of::<T>()))
    }
    let mut bytes = Weight::default();
    let (path_identity, _) = locator.retained_path_allocation();
    let path_bytes = shared_rows::<crate::analyzer::semantic::WorkspaceRelativePath>(1)
        .saturating_add(text(locator.path().as_str()));
    bytes = bytes.saturating_add(shared.charge(path_identity, path_bytes));
    let declaration = locator.declaration();
    let (declaration_identity, _) = declaration.retained_allocation();
    let segments = declaration.segments();
    let declaration_bytes =
        shared_rows::<crate::analyzer::semantic::DeclarationSegment>(segments.len())
            .saturating_add(
                segments
                    .iter()
                    .filter_map(|segment| segment.name())
                    .fold(0, |bytes, name| bytes.saturating_add(text(name))),
            );
    bytes.saturating_add(shared.charge(declaration_identity, declaration_bytes))
}

fn place(place: &SemanticPlace, shared: &mut SharedAllocations) -> Weight {
    match place {
        SemanticPlace::LocalBinding(binding) => locator(binding, shared),
        _ => Weight::default(),
    }
}

fn target(target: &CallableTarget, shared: &mut SharedAllocations) -> Weight {
    match target {
        CallableTarget::Local(_) => Weight::default(),
        CallableTarget::Unmaterialized(unmaterialized) => locator(unmaterialized, shared),
        CallableTarget::External(external) => locator(external, shared),
        CallableTarget::Artifact(artifact) => {
            let identity = artifact.identity();
            let signature = &identity.signature;
            // The identity's strings and vectors are owned, so their capacity
            // is what is retained.
            let mut bytes = heap(size_of_val(identity))
                .saturating_add(string(&identity.id))
                .saturating_add(string(&identity.artifact_sha256))
                .saturating_add(string(&identity.package_identity))
                .saturating_add(string(&identity.anchor.file))
                .saturating_add(vec_bytes(&identity.lexical_owner_chain))
                .saturating_add(string(&signature.function_type.file))
                .saturating_add(vec_bytes(&signature.parameters))
                .saturating_add(vec_bytes(&signature.results))
                .saturating_add(vec_bytes(&signature.declaration_chain));
            for owner in &identity.lexical_owner_chain {
                bytes = bytes.saturating_add(string(&owner.file));
            }
            for parameter in signature.parameters.iter().chain(&signature.results) {
                bytes = bytes.saturating_add(string(&parameter.type_node.file));
            }
            for declaration in &signature.declaration_chain {
                bytes = bytes.saturating_add(string(&declaration.file));
            }
            Weight::both(bytes)
        }
    }
}

/// The candidates of one resolution: an array for a set, none for one target
/// or none held inline in the row.
fn resolution(resolution: &CallableTargetResolution, shared: &mut SharedAllocations) -> Weight {
    let candidates = resolution.candidates();
    let held_inline = matches!(resolution, CallableTargetResolution::Proven(_));
    let mut bytes = Weight::both(if held_inline { 0 } else { array(candidates) });
    for candidate in candidates {
        bytes = bytes.saturating_add(target(candidate, shared));
    }
    bytes
}

fn drop_behavior(behavior: &DropBehavior, shared: &mut SharedAllocations) -> Weight {
    match behavior {
        DropBehavior::Destructor(targets) => resolution(targets, shared),
        _ => Weight::default(),
    }
}

/// Heap newly allocated when a canonical cleanup key clones a node. Locator
/// allocations are Arc-backed and stay shared; candidate arrays and artifact
/// callable identities are deep-cloned.
pub(crate) fn cleanup_node_clone_heap_bytes(node: &CleanupChainNode) -> u64 {
    let mut bytes = array(&node.actions).saturating_add(array(&node.owners));
    for entry in &node.actions {
        bytes = bytes.saturating_add(cleanup_action_clone_heap_bytes(entry));
    }
    bytes
}

pub(crate) fn cleanup_action_clone_heap_bytes(entry: &super::ir::CleanupActionEntry) -> u64 {
    if let crate::analyzer::semantic::cfg::ScopeCleanupAction::Drop { behavior, .. } = &entry.action
    {
        drop_behavior(behavior, &mut SharedAllocations::counting()).local
    } else {
        0
    }
}

/// The retained slices of one procedure, read from a body or from the parts a
/// body is built from. Guard and switch facts have a different row type in the
/// two forms, so each form weighs them itself.
pub(crate) struct ProcedureRows<'a> {
    locator: &'a SemanticLocator,
    source_range_holes: Rows<'a, SourceSpan>,
    declared_result_classes: Rows<'a, StaticTypeClass>,
    values: Rows<'a, SemanticValue>,
    allocations: Rows<'a, AllocationSite>,
    memory_locations: Rows<'a, MemoryLocation>,
    occurrence_metadata: Option<&'a ProcedureOccurrenceMetadata>,
    occurrence_metadata_header_bytes: u64,
    sparse_metadata_bytes: u64,
    captures: Rows<'a, CaptureBinding>,
    call_sites: Rows<'a, SemanticCallSite>,
    source_mappings: Rows<'a, SourceMapping>,
    statement_entries: Rows<'a, StatementEntrySite>,
    program_point_sources: Rows<'a, ProgramPointSourceSite>,
    loop_sites: Rows<'a, LoopSite>,
    evidence_rows: Rows<'a, Evidence>,
    gaps: Rows<'a, SemanticGap>,
    blocks: Rows<'a, BasicBlock>,
    points: Rows<'a, ProgramPoint>,
    control_edges: Rows<'a, ControlEdge>,
    cleanup_chains: &'a CleanupChains,
    drops: Rows<'a, DropFact>,
    move_outs: Rows<'a, MoveOutFact>,
    scope_ends: Rows<'a, ScopeEndFact>,
    pointer_origins: Rows<'a, PointerOrigin>,
    pointer_aliases: Rows<'a, PointerAlias>,
    pointer_accesses: Rows<'a, PointerAccess>,
    pointer_invalidations: Rows<'a, PointerInvalidation>,
    incomplete_facts: Rows<'a, SemanticIncompleteFact>,
    receiver_type_facts: Rows<'a, CallReceiverTypeFact>,
    guarded_pattern_projections: Rows<'a, GuardedPatternProjection>,
    guard_fact_bytes: u64,
    switch_fact_bytes: u64,
    /// Vectors only parts carry: lowering coverage proofs and the Go builtin
    /// assumptions the artifact holds on its base.
    parts_only_bytes: u64,
}

impl<'a> ProcedureRows<'a> {
    pub(crate) fn of_parts(parts: &'a ProcedureSemanticsParts) -> Self {
        Self {
            locator: &parts.locator,
            source_range_holes: Rows::vec(&parts.source_range_holes),
            declared_result_classes: Rows::exact(
                parts.declared_result_classes.as_deref().unwrap_or(&[]),
            ),
            values: Rows::vec(&parts.values),
            allocations: Rows::vec(&parts.allocations),
            memory_locations: Rows::vec(&parts.memory_locations),
            occurrence_metadata: parts.occurrence_metadata(),
            occurrence_metadata_header_bytes: parts
                .occurrence_metadata()
                .map_or(0, |_| heap(size_of::<ProcedureOccurrenceMetadata>())),
            sparse_metadata_bytes: 0,
            captures: Rows::vec(&parts.captures),
            call_sites: Rows::vec(&parts.call_sites),
            source_mappings: Rows::vec(&parts.source_mappings),
            statement_entries: Rows::vec(&parts.statement_entries),
            program_point_sources: Rows::vec(&parts.program_point_sources),
            loop_sites: Rows::vec(&parts.loop_sites),
            evidence_rows: Rows::vec(&parts.evidence_rows),
            gaps: Rows::vec(&parts.gaps),
            blocks: Rows::vec(&parts.blocks),
            points: Rows::vec(&parts.points),
            control_edges: Rows::vec(&parts.control_edges),
            cleanup_chains: &parts.cleanup_chains,
            drops: Rows::vec(&parts.drops),
            move_outs: Rows::vec(&parts.move_outs),
            scope_ends: Rows::vec(&parts.scope_ends),
            pointer_origins: Rows::vec(&parts.pointer_origins),
            pointer_aliases: Rows::vec(&parts.pointer_aliases),
            pointer_accesses: Rows::vec(&parts.pointer_accesses),
            pointer_invalidations: Rows::vec(&parts.pointer_invalidations),
            incomplete_facts: Rows::vec(&parts.incomplete_facts),
            receiver_type_facts: Rows::vec(&parts.receiver_type_facts),
            guarded_pattern_projections: Rows::vec(&parts.guarded_pattern_projections),
            guard_fact_bytes: vec_bytes(&parts.guard_facts),
            switch_fact_bytes: parts
                .switch_facts
                .iter()
                .fold(vec_bytes(&parts.switch_facts), |bytes, fact| {
                    bytes.saturating_add(vec_bytes(&fact.cases))
                }),
            parts_only_bytes: vec_bytes(&parts.footprint_coverage.call_target_obligations)
                .saturating_add(vec_bytes(&parts.footprint_coverage.residual_conversions))
                .saturating_add(vec_bytes(&parts.call_control_coverage.branches))
                .saturating_add(vec_bytes(
                    &parts.call_control_coverage.call_target_obligations,
                ))
                .saturating_add(vec_bytes(&parts.call_control_coverage.residual_conversions))
                .saturating_add(vec_bytes(&parts.go_predeclared_builtin_assumptions)),
        }
    }

    pub(crate) fn of_body(body: &'a ProcedureBody) -> Self {
        Self {
            locator: body.locator(),
            source_range_holes: Rows::exact(body.source_range_holes()),
            declared_result_classes: Rows::exact(body.declared_result_classes().unwrap_or(&[])),
            values: Rows::exact(body.values()),
            allocations: Rows::exact(body.allocations()),
            memory_locations: Rows::exact(body.memory_locations()),
            occurrence_metadata: body.occurrence_metadata(),
            occurrence_metadata_header_bytes: 0,
            sparse_metadata_bytes: body.metadata_retained_bytes(),
            captures: Rows::exact(body.captures()),
            call_sites: Rows::exact(body.call_sites()),
            source_mappings: Rows::exact(body.source_mappings()),
            statement_entries: Rows::exact(body.statement_entries()),
            program_point_sources: Rows::exact(body.program_point_sources()),
            loop_sites: Rows::exact(body.loop_sites()),
            evidence_rows: Rows::exact(body.evidence_rows()),
            gaps: Rows::exact(body.gaps()),
            blocks: Rows::exact(body.blocks()),
            points: Rows::exact(body.points()),
            control_edges: Rows::exact(body.control_edges()),
            cleanup_chains: body.cleanup_chains(),
            drops: Rows::exact(body.drops()),
            move_outs: Rows::exact(body.move_outs()),
            scope_ends: Rows::exact(body.scope_ends()),
            pointer_origins: Rows::exact(body.pointer_origins()),
            pointer_aliases: Rows::exact(body.pointer_aliases()),
            pointer_accesses: Rows::exact(body.pointer_accesses()),
            pointer_invalidations: Rows::exact(body.pointer_invalidations()),
            incomplete_facts: Rows::exact(body.incomplete_facts()),
            receiver_type_facts: Rows::exact(body.receiver_type_facts()),
            guarded_pattern_projections: Rows::exact(body.guarded_pattern_projections()),
            guard_fact_bytes: array(body.guard_facts()),
            switch_fact_bytes: array(body.switch_facts()).saturating_add(
                body.switch_facts()
                    .iter()
                    .fold(0, |bytes, fact| bytes.saturating_add(array(&fact.cases))),
            ),
            parts_only_bytes: array(body.go_predeclared_builtin_assumptions()),
        }
    }

    /// Conservative bytes of the three arrays allocated when freezing a CFG:
    /// two point-indexed `u32` offset slices and the incoming edge-id slice.
    pub(crate) fn frozen_cfg_index_bytes(points: usize, edges: usize) -> u64 {
        let offsets = points.saturating_add(1);
        array_with_capacity::<u32>(offsets)
            .saturating_mul(2)
            .saturating_add(array_with_capacity::<
                crate::analyzer::semantic::ControlEdgeId,
            >(edges))
    }

    /// Bytes of the arrays and strings this procedure retains, including the
    /// frozen CFG offset and incoming edge-id arrays, without its body
    /// allocation and without the derived indexes weighed beside it.
    /// `shared` is the walk's allocation ledger: shared locator pieces and gap
    /// details reached more than once are charged once. Returns the body's
    /// contribution to the enclosing weight and its standalone weight, which
    /// are equal when the ledger is fresh.
    pub(crate) fn heap_bytes(&self, shared: &mut SharedAllocations) -> (u64, u64) {
        let frozen =
            Self::frozen_cfg_index_bytes(self.points.slice.len(), self.control_edges.slice.len());
        let (enclosing, standalone) = self.live_heap_bytes(shared);
        (
            enclosing.saturating_add(frozen),
            standalone.saturating_add(frozen),
        )
    }

    /// Live heap bytes of this procedure's arrays and strings before CFG
    /// freeze, excluding the point-offset and incoming edge-id arrays that
    /// `freeze_index_bytes` allocates when building the frozen body.
    pub(crate) fn live_heap_bytes(&self, shared: &mut SharedAllocations) -> (u64, u64) {
        let mut inline = 0u64;
        let mut add = |more: u64| inline = inline.saturating_add(more);
        let mut shared_bytes = Weight::default();
        let mut add_shared = |more: Weight| shared_bytes = shared_bytes.saturating_add(more);

        // The key the artifact's locator index clones from this locator is
        // weighed with that index (`ArtifactBase`), not here: a body that is
        // not in the table has no key.
        add_shared(locator(self.locator, shared));
        add(self.source_range_holes.bytes());
        add(self.declared_result_classes.bytes());
        add(self.values.bytes());
        add(self.allocations.bytes());
        add(self.memory_locations.bytes());
        if let Some(metadata) = self.occurrence_metadata {
            let (calls, writes) = metadata.allocation_capacities();
            add(array_with_capacity::<CertifiedCall>(calls));
            add(array_with_capacity::<CertifiedIndexedWrite>(writes));
        }
        add(self.occurrence_metadata_header_bytes);
        add(self.sparse_metadata_bytes);
        add(self.captures.bytes());
        add(self.call_sites.bytes());
        add(self.source_mappings.bytes());
        add(self.statement_entries.bytes());
        add(self.program_point_sources.bytes());
        add(self.loop_sites.bytes());
        add(self.evidence_rows.bytes());
        add(self.gaps.bytes());
        add(self.blocks.bytes());
        add(self.points.bytes());
        add(self.control_edges.bytes());
        add(self.drops.bytes());
        add(self.move_outs.bytes());
        add(self.scope_ends.bytes());
        add(self.pointer_origins.bytes());
        add(self.pointer_aliases.bytes());
        add(self.pointer_accesses.bytes());
        add(self.pointer_invalidations.bytes());
        add(self.incomplete_facts.bytes());
        add(self.receiver_type_facts.bytes());
        add(self.guarded_pattern_projections.bytes());
        add(self.guard_fact_bytes);
        add(self.switch_fact_bytes);
        add(self.parts_only_bytes);

        add_shared(self.cleanup_heap_bytes(shared));

        for value in self.values.slice {
            add(match &value.kind {
                SemanticValueKind::LanguageDefined(name)
                | SemanticValueKind::ConstantString(name) => text(name),
                SemanticValueKind::Parameter {
                    multiplicity, name, ..
                } => name.as_deref().map_or(0, text).saturating_add(
                    if let FormalMultiplicity::Rest(ArgumentDomain::LanguageDefined(domain)) =
                        multiplicity
                    {
                        text(domain)
                    } else {
                        0
                    },
                ),
                _ => 0,
            });
        }
        for allocation in self.allocations.slice {
            if let AllocationKind::LanguageDefined(name) = &allocation.kind {
                add(text(name));
            }
        }
        for location in self.memory_locations.slice {
            match &location.kind {
                MemoryLocationKind::Field { member, .. }
                | MemoryLocationKind::Static { member } => add_shared(locator(member, shared)),
                MemoryLocationKind::Property { key, .. } => add(heap(key.capacity())),
                _ => {}
            }
        }
        for capture in self.captures.slice {
            if let CaptureMode::LanguageDefined(name) = &capture.mode {
                add(text(name));
            }
        }
        for call in self.call_sites.slice {
            add(array(&call.arguments));
            add(array(&call.normal_results));
            for argument in call.arguments.iter() {
                add(argument.keyword.as_deref().map_or(0, text));
                if let Some(ArgumentDomain::LanguageDefined(name)) = argument.expansion.domain() {
                    add(text(name));
                }
            }
            if let Some(selection) = &call.member_selection {
                add(heap(size_of::<DeferredMemberSelection>()));
                add(text(&selection.member));
                add_shared(
                    selection
                        .receiver_place
                        .as_ref()
                        .map_or_else(Weight::default, |receiver| place(receiver, shared)),
                );
            }
            add_shared(resolution(&call.declared_targets, shared));
        }
        for mapping in self.source_mappings.slice {
            add_shared(locator(&mapping.locator, shared));
        }
        for fact in self.drops.slice {
            add_shared(place(&fact.place, shared));
            add_shared(drop_behavior(&fact.behavior, shared));
        }
        for fact in self.move_outs.slice {
            add_shared(place(&fact.place, shared));
        }
        for fact in self.scope_ends.slice {
            add_shared(place(&fact.place, shared));
        }
        for fact in self.receiver_type_facts.slice {
            add(array(&fact.receiver_type));
            add(fact
                .receiver_type
                .iter()
                .fold(0, |bytes, segment| bytes.saturating_add(text(segment))));
            add(text(&fact.member));
        }
        for origin in self.pointer_origins.slice {
            if let PointerOriginKind::StackPlace { place: origin } = &origin.kind {
                add_shared(place(origin, shared));
            }
        }
        for fact in self.incomplete_facts.slice {
            if let SemanticIncompleteSubject::Place(subject) = &fact.subject {
                add_shared(place(subject, shared));
            }
        }
        for evidence in self.evidence_rows.slice {
            add(array(&evidence.sources));
            if let ProofStatus::Unproven(detail) = &evidence.proof {
                add(text(detail));
            }
            if let EvidenceCompleteness::Partial(detail) = &evidence.completeness {
                add(text(detail));
            }
        }
        for gap in self.gaps.slice {
            // The detail is a shared `Arc<str>`: its two counters, then the
            // text. Decoded gaps that name one text entry share the
            // allocation, so the walk charges it once.
            add_shared(shared.charge(
                gap.detail.as_ptr() as usize,
                heap(2 * size_of::<usize>() + gap.detail.len()),
            ));
        }
        for block in self.blocks.slice {
            add(array(&block.points));
        }
        for candidate in self.guarded_pattern_projections.slice {
            add(array(&candidate.path));
            for step in candidate.path.iter() {
                match step {
                    PatternProjectionStep::Named(name)
                    | PatternProjectionStep::Variant { declaration: name } => add(text(name)),
                    _ => {}
                }
            }
        }
        for point in self.points.slice {
            add(array(&point.events));
            for event in point.events.iter() {
                match &event.effect {
                    SemanticEffect::CallableCreation { callable, .. }
                    | SemanticEffect::CallableReference { callable, .. } => {
                        add_shared(resolution(&callable.targets, shared));
                    }
                    SemanticEffect::AggregateInitializer { selector, .. } => {
                        add_shared(locator(selector, shared));
                    }
                    _ => {}
                }
            }
        }
        (
            inline.saturating_add(shared_bytes.shared),
            inline.saturating_add(shared_bytes.local),
        )
    }

    /// The cleanup chains' stored arrays: nodes with their action and owner
    /// rows, anchors, and the projection cursor tables.
    fn cleanup_heap_bytes(&self, shared: &mut SharedAllocations) -> Weight {
        let chains = self.cleanup_chains;
        let mut bytes = Weight::both(
            array(chains.nodes())
                .saturating_add(array(chains.anchors()))
                .saturating_add(array(chains.projections())),
        );
        for node in chains.nodes() {
            bytes = bytes.saturating_add(Weight::both(
                array(&node.actions).saturating_add(array(&node.owners)),
            ));
            for entry in node.actions.iter() {
                bytes = bytes.saturating_add(match &entry.action {
                    crate::analyzer::semantic::cfg::ScopeCleanupAction::Drop {
                        place: dropped,
                        behavior,
                        ..
                    } => place(dropped, shared).saturating_add(drop_behavior(behavior, shared)),
                    crate::analyzer::semantic::cfg::ScopeCleanupAction::ScopeEnd {
                        place: ended,
                        ..
                    } => place(ended, shared),
                });
            }
            for entry in node.owners.iter() {
                bytes = bytes.saturating_add(place(&entry.place, shared));
            }
        }
        for projection in chains.projections() {
            bytes = bytes.saturating_add(Weight::both(array(projection)));
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    use crate::analyzer::semantic::service::procedure_parts_retained_bytes;
    use crate::analyzer::semantic::{
        ArgumentDomain, CallInvocationMode, CallSiteId, CallableTargetResolution,
        ClosedCallBuiltin, ClosedCallTransfer, ClosedCallTransferForm, ControlContinuation,
        DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, EvidenceId,
        ExecutionTiming, ProcedureId, ProcedureKind, ProcedureSemanticsParts, SemanticCallArgument,
        SemanticCallSite, SemanticLanguage, SemanticRole, SourceAnchor, SourceMapping,
        SourceMappingId, SourceMappingKind, SourcePosition, SourceSpan, ValueId, WorkspaceMountId,
        WorkspaceRelativePath,
    };

    fn anchor() -> SourceAnchor {
        SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1))
                .expect("span"),
            0,
        )
    }

    fn declaration() -> DeclarationLocator {
        DeclarationLocator::new(vec![
            DeclarationSegment::named(DeclarationSegmentKind::Function, "fixture", anchor(), 0)
                .expect("segment"),
        ])
        .expect("declaration")
    }

    fn locator(declaration: DeclarationLocator, role: SemanticRole) -> SemanticLocator {
        SemanticLocator::new(
            WorkspaceMountId::hash_bytes(b"retained-weight-shared-locator"),
            WorkspaceRelativePath::new("fixture.rs").expect("path"),
            SemanticLanguage::Standard(brokk_bifrost_core::analyzer::model::Language::Rust),
            declaration,
            role,
            anchor(),
        )
    }

    /// One body plus `mappings` source mappings. A mapping shares the body
    /// locator's path and declaration unless it is asked to allocate its own.
    fn parts(mappings: usize, independent_second: bool) -> ProcedureSemanticsParts {
        let body = locator(declaration(), SemanticRole::Procedure);
        let mut parts = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            body.clone(),
            ProcedureKind::Function,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            ProcedureSemanticsParts::may_replace_properties(),
        );
        parts.source_mappings = Vec::with_capacity(2);
        for id in 0..mappings {
            let locator = if id == 1 && independent_second {
                locator(declaration(), SemanticRole::ProgramPoint)
            } else {
                body.with_declaration_role_anchor(
                    body.declaration().clone(),
                    SemanticRole::ProgramPoint,
                    anchor(),
                )
            };
            parts.source_mappings.push(SourceMapping {
                id: SourceMappingId::new(id as u32),
                locator,
                kind: SourceMappingKind::Exact,
                ast_identity: None,
            });
        }
        parts
    }

    #[test]
    #[hardwon("#16733: a locator's shared path and declaration were charged once per use")]
    fn a_locator_shared_by_a_body_and_a_mapping_is_charged_once() {
        let one = procedure_parts_retained_bytes(&parts(1, false));
        let two_shared = procedure_parts_retained_bytes(&parts(2, false));
        let two_independent = procedure_parts_retained_bytes(&parts(2, true));
        assert_eq!(
            two_shared, one,
            "the second mapping shares the body's path and declaration allocations"
        );
        assert!(
            two_independent > one,
            "an independently allocated locator is charged in full"
        );
    }

    #[test]
    #[hardwon(
        "#22105: sparse occurrence metadata kept its box charge after joining the live carrier"
    )]
    fn live_invocation_occurrence_only_metadata_retains_its_header_and_rows() {
        let mut without_occurrence = parts(1, false);
        let mut with_occurrence = parts(1, false);
        let call = SemanticCallSite {
            id: CallSiteId::new(0),
            point: crate::analyzer::semantic::ProgramPointId::new(0),
            invocation_mode: CallInvocationMode::Ordinary,
            execution_timing: ExecutionTiming::SameEvaluation,
            callee: ValueId::new(0),
            receiver: Some(ValueId::new(1)),
            member_selection: None,
            arguments: Box::new([SemanticCallArgument::direct(
                ValueId::new(4),
                ArgumentDomain::Positional,
            )]),
            normal_results: Box::new([]),
            result: Some(ValueId::new(2)),
            thrown: Some(ValueId::new(3)),
            declared_targets: CallableTargetResolution::Unknown,
            target_evidence: EvidenceId::new(0),
            normal_continuation: ControlContinuation::Target(
                crate::analyzer::semantic::ProgramPointId::new(1),
            ),
            exceptional_continuation: ControlContinuation::Target(
                crate::analyzer::semantic::ProgramPointId::new(2),
            ),
            source: SourceMappingId::new(0),
            evidence: EvidenceId::new(0),
        };
        let certificate = ClosedCallTransfer::try_new(
            ClosedCallTransferForm::StoreArgument { slot: 0 },
            crate::analyzer::semantic::AllocationId::new(0),
            ClosedCallBuiltin::PythonListAppend,
            &call,
        )
        .expect("closed call certificate is structurally valid");
        without_occurrence.call_sites.push(call.clone());
        with_occurrence.call_sites.push(call);
        with_occurrence
            .insert_certified_call(CallSiteId::new(0), certificate)
            .expect("call certificate attaches to its row");

        let metadata = with_occurrence
            .occurrence_metadata()
            .expect("certificate creates sparse metadata");
        let (calls, writes) = metadata.allocation_capacities();
        let expected_delta = heap(size_of::<ProcedureOccurrenceMetadata>())
            .saturating_add(array_with_capacity::<CertifiedCall>(calls))
            .saturating_add(array_with_capacity::<CertifiedIndexedWrite>(writes));
        let baseline = procedure_parts_retained_bytes(&without_occurrence) as u64;
        let retained = procedure_parts_retained_bytes(&with_occurrence) as u64;
        assert_eq!(retained.saturating_sub(baseline), expected_delta);
    }
}
