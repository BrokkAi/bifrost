use crate::analyzer::semantic::ids::ProgramPointId;

use crate::analyzer::semantic::ids::SourceSpan;
use crate::analyzer::semantic::ids::ValueId;

use crate::analyzer::semantic::ir::ValueTransfer;

use crate::analyzer::semantic::ir::ArgumentDomain;

use crate::analyzer::semantic::ir::CallArgumentExpansion;

use crate::analyzer::semantic::ir::CallSiteHandle;

use crate::analyzer::semantic::ir::CallerReceiverBinding;

use crate::analyzer::semantic::ir::FormalMultiplicity;

use crate::analyzer::semantic::ir::ProcedureHandle;

use crate::analyzer::semantic::ir::ProcedureKind;

use crate::analyzer::semantic::ir::ProcedureReceiverBinding;

use crate::analyzer::semantic::ir::ProcedureSemantics;

use crate::analyzer::semantic::ir::ProofStatus;

use crate::analyzer::semantic::ir::SemanticCallSite;

use crate::analyzer::semantic::SemanticCapability;
use crate::analyzer::semantic::ir::AllocationKind;
use crate::analyzer::semantic::ir::MemoryLocationKind;
use crate::analyzer::semantic::ir::SemanticEffect;
use crate::analyzer::semantic::ir::SemanticGapSubject;
use crate::analyzer::semantic::ir::SemanticValueKind;
use crate::analyzer::semantic::ir::TransferKind;
use crate::analyzer::semantic::ir::ValueFlowKind;
use crate::analyzer::semantic::oracle::value_flow::CollapseRead;
use crate::analyzer::semantic::oracle::value_flow::ValueFlowEndpoint;
use crate::analyzer::semantic::oracle::value_flow::ValueFlowRelationKind;
use crate::analyzer::semantic::oracle::value_flow::ValueFlowSnapshot;
use brokk_bifrost_core::analyzer::language_knowledge::ScalarObjectFieldKind;

use crate::analyzer::semantic::ir::ValueHandle;

use crate::analyzer::semantic::oracle::dispatch::DispatchCandidate;

use crate::analyzer::semantic::oracle::error::OracleContractError;

use crate::analyzer::semantic::oracle::error::require_same_procedure;

use crate::analyzer::semantic::oracle::limits::OracleLimits;

use crate::analyzer::semantic::oracle::model::AccessPathAtPoint;

use crate::analyzer::semantic::oracle::model::ObservationPhase;

use crate::analyzer::semantic::oracle::model::OracleCallContext;

use crate::analyzer::semantic::oracle::model::ProcedurePortHandle;

use crate::analyzer::semantic::oracle::model::ProcedurePortKind;

use crate::analyzer::semantic::oracle::relation::CandidateCoverage;

use crate::analyzer::semantic::oracle::relation::EvidenceBacked;

use crate::analyzer::semantic::oracle::relation::OracleCandidate;

use crate::analyzer::semantic::oracle::relation::OracleRelationHandle;

use crate::analyzer::semantic::oracle::relation::OracleRelationKind;

use crate::analyzer::semantic::oracle::relation::OracleRelationOwner;

use crate::analyzer::semantic::oracle::relation::collect_bounded;

use crate::analyzer::semantic::oracle::relation::validate_retained_relation_arenas;

use crate::analyzer::semantic::call_conversion::ConversionUnknown;

/// The caller-side endpoint used by one argument binding.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallArgumentEndpoint {
    Value(ValueHandle),
    Location {
        value: ValueHandle,
        location: Box<AccessPathAtPoint>,
    },
}

/// The storage relationship of an actual and its formal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallStorageSharing {
    Shares,
    Isolated,
    Unknown,
}

/// The member of a by-value actual that a callee heap output writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallWrittenMember {
    /// An exact direct field of the copied aggregate, with no traversal.
    DirectField,
    /// A path whose storage isolation is not established by the copy alone.
    MayTraverseReferent,
}

/// Fields for which every matching store in the callee writes the formal's
/// own cell. This is shared by composition and ICFG writeback. In particular,
/// a single Field selector alone cannot exclude Rust DerefMut or a Go
/// promoted field through an embedded pointer.
pub fn direct_formal_store_fields(
    callee: &ProcedureHandle,
    formal: &crate::analyzer::semantic::partial_flow::PartialFlowPort,
) -> Box<[crate::analyzer::semantic::SemanticLocator]> {
    use crate::analyzer::semantic::partial_flow::PartialFlowPort;
    use std::collections::{HashMap, HashSet};

    let semantics = callee.semantics();
    let formal_values = semantics
        .values()
        .iter()
        .filter(|value| match (&value.kind, formal) {
            (
                SemanticValueKind::Parameter { ordinal: left, .. },
                PartialFlowPort::Parameter { ordinal: right },
            ) => left == right,
            (SemanticValueKind::Receiver { .. }, PartialFlowPort::Receiver) => true,
            _ => false,
        })
        .map(|value| value.id)
        .collect::<HashSet<_>>();
    // Adapters materialize a direct spelling of a formal (`p.f`) as a
    // Temporary with one lexical Parameter/Receiver flow from the formal.
    // A local alias has a Local flow instead and cannot certify this proof.
    let mut direct_uses = HashSet::new();
    let mut other_origins = HashSet::new();
    let mut copy_sources = Vec::new();
    let mut value_sources: HashMap<ValueId, Vec<ValueId>> = HashMap::new();
    for point in semantics.points() {
        for event in &point.events {
            match event.effect {
                SemanticEffect::ValueFlow {
                    kind,
                    source,
                    target,
                } => {
                    value_sources.entry(target).or_default().push(source);
                    if matches!(kind, ValueFlowKind::Transfer(transfer) if transfer.kind == TransferKind::AggregateCopy)
                    {
                        copy_sources.push((target, source));
                    }
                    if formal_values.contains(&source)
                        && matches!(kind, ValueFlowKind::Parameter | ValueFlowKind::Receiver)
                    {
                        direct_uses.insert(target);
                    } else {
                        other_origins.insert(target);
                    }
                }
                SemanticEffect::Assignment { target, value } => {
                    value_sources.entry(target).or_default().push(value);
                    other_origins.insert(target);
                }
                _ => {}
            }
        }
    }
    // An exact aggregate copy owns fresh direct member cells. A parallel
    // Assignment from the same source records value dependence, not another
    // storage identity. Stores to the copy therefore cannot disprove a store
    // to the formal's own field.
    let isolated_copies = copy_sources
        .into_iter()
        .filter_map(|(target, source)| {
            let direct_source = formal_values.contains(&source)
                || direct_uses.contains(&source) && !other_origins.contains(&source);
            (direct_source
                && value_sources[&target]
                    .iter()
                    .all(|origin| *origin == source))
            .then_some(target)
        })
        .collect::<HashSet<_>>();
    let blocked_points = semantics
        .logical_gaps()
        .filter(|gap| {
            matches!(
                gap.base.capability,
                SemanticCapability::FieldMemory | SemanticCapability::Calls
            ) || matches!(gap.subject(), SemanticGapSubject::Point)
                && gap.base.capability == SemanticCapability::Assignments
        })
        .map(|gap| gap.base.point)
        .collect::<HashSet<_>>();
    let mut fields = HashMap::new();
    for point in semantics.points() {
        let point_has_gap = blocked_points.contains(&point.id);
        let point_dereferences = point.events.iter().any(|event| match event.effect {
            SemanticEffect::MemoryLoad { location, .. }
            | SemanticEffect::MemoryStore { location, .. } => {
                semantics.memory_location(location).is_some_and(|location| {
                    matches!(location.kind, MemoryLocationKind::Dereference { .. })
                })
            }
            _ => false,
        });
        for event in &point.events {
            let SemanticEffect::MemoryStore { location, .. } = event.effect else {
                continue;
            };
            let Some(location) = semantics.memory_location(location) else {
                continue;
            };
            let MemoryLocationKind::Field { base, ref member } = location.kind else {
                continue;
            };
            if isolated_copies.contains(&base) {
                continue;
            }
            let direct = (formal_values.contains(&base)
                || direct_uses.contains(&base) && !other_origins.contains(&base))
                && !point_has_gap
                && !point_dereferences;
            fields
                .entry(member.clone())
                .and_modify(|safe: &mut bool| *safe &= direct)
                .or_insert(direct);
        }
    }
    fields
        .into_iter()
        .filter_map(|(field, safe)| safe.then_some(field))
        .collect()
}

/// Incoming value relations for one immutable procedure snapshot. Keep this
/// alongside the snapshot only for the query that reads it.
pub struct CallStorageRelationIndex {
    incoming: std::collections::HashMap<ValueId, Vec<usize>>,
    construction_points: std::collections::HashMap<SourceSpan, Vec<usize>>,
    relation_count: usize,
}

impl CallStorageRelationIndex {
    /// Owned index tables and their actual vector buffers only; no query.
    #[doc(hidden)]
    pub fn retained_artifacts(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.map(&self.incoming);
        census.map(&self.construction_points);
        for entries in self
            .incoming
            .values()
            .chain(self.construction_points.values())
        {
            census.owned_vec(entries);
        }
    }

    pub fn new(snapshot: &ValueFlowSnapshot) -> Self {
        let mut incoming = std::collections::HashMap::<ValueId, Vec<usize>>::new();
        for (index, relation) in snapshot.relations().iter().enumerate() {
            if let ValueFlowEndpoint::Value(target) = &relation.target {
                incoming.entry(target.id()).or_default().push(index);
            }
        }
        let semantics = snapshot.procedure().semantics();
        let mut construction_points = std::collections::HashMap::<SourceSpan, Vec<usize>>::new();
        for (index, point) in semantics.points().iter().enumerate() {
            let source = semantics
                .source_mapping(point.source)
                .expect("a point names its live source");
            construction_points
                .entry(source.locator.anchor().span())
                .or_default()
                .push(index);
        }
        Self {
            incoming,
            construction_points,
            relation_count: snapshot.relations().len(),
        }
    }
}

/// Classify a call actual from structured value-flow origins. An untraced
/// reference is unknown; an aggregate copy or a Rust struct allocation
/// proves independent storage for a by-value formal.
pub fn argument_shares_storage_with_formal(
    actual: &CallArgumentEndpoint,
    mode: CallPassingMode,
    member: CallWrittenMember,
    snapshot: &ValueFlowSnapshot,
    index: &CallStorageRelationIndex,
) -> CallStorageSharing {
    if mode != CallPassingMode::Value {
        return CallStorageSharing::Shares;
    }
    if matches!(actual, CallArgumentEndpoint::Location { .. }) {
        return CallStorageSharing::Shares;
    }
    assert_eq!(index.relation_count, snapshot.relations().len());
    let mut pending = vec![actual.value().id()];
    let mut seen = std::collections::HashSet::new();
    let mut isolated = false;
    let mut unknown = false;
    while let Some(value) = pending.pop() {
        if !seen.insert(value) {
            continue;
        }
        if snapshot
            .procedure()
            .semantics()
            .value(value)
            .is_some_and(|value| value.kind == SemanticValueKind::Address)
        {
            return CallStorageSharing::Shares;
        }
        let Some(relations) = index.incoming.get(&value) else {
            unknown = true;
            continue;
        };
        // A collapse records a member's contribution to an aggregate's
        // contents, not another storage origin for its own direct cells. A
        // proven copy isolates those cells even when another member is a
        // pointer. Traversal through that member still needs scalar proof.
        let has_direct_copy = member == CallWrittenMember::DirectField
            && has_proven_value_transfer(snapshot, index, value);
        for &relation_index in relations {
            let relation = &snapshot.relations()[relation_index];
            if !relation.is_proven_complete() {
                unknown = true;
                continue;
            }
            match (relation.kind, relation.transfer, &relation.source) {
                (ValueFlowRelationKind::Allocation, _, _)
                    if scalar_object_allocation(snapshot, index, value) =>
                {
                    isolated = true
                }
                // A by-value let also publishes its own fresh Allocation.
                // The proven copy, rather than that allocation's fields,
                // certifies isolation of this value's direct cells.
                (ValueFlowRelationKind::Allocation, _, _) if has_direct_copy => {}
                (
                    ValueFlowRelationKind::Assignment,
                    Some(transfer),
                    ValueFlowEndpoint::Value(source),
                ) if matches!(transfer.kind, TransferKind::AggregateCopy | TransferKind::Move { .. })
                    && (member == CallWrittenMember::DirectField
                        || scalar_object_origin(snapshot, index, source.id())) =>
                {
                    isolated = true
                }
                (ValueFlowRelationKind::Assignment, None, ValueFlowEndpoint::Value(source))
                    if member == CallWrittenMember::DirectField
                        && relations.iter().any(|&other| {
                            let copy = &snapshot.relations()[other];
                            copy.is_proven_complete()
                                && copy.kind == ValueFlowRelationKind::Assignment
                                && copy.transfer.is_some_and(|transfer| matches!(transfer.kind, TransferKind::AggregateCopy | TransferKind::Move { .. }))
                                && matches!(&copy.source, ValueFlowEndpoint::Value(from) if from.id() == source.id())
                        }) => {}
                (ValueFlowRelationKind::Assignment, None, ValueFlowEndpoint::Value(source)) => {
                    pending.push(source.id());
                }
                (
                    ValueFlowRelationKind::ContainerCollapse,
                    _,
                    ValueFlowEndpoint::Location(location),
                ) if has_direct_copy
                    && relation.collapse_read == Some(CollapseRead::Root)
                    && matches!(location.path().root(),
                        crate::analyzer::semantic::AccessPathRoot::Value(root)
                            if relations.iter().any(|&other| {
                                let copy = &snapshot.relations()[other];
                                copy.is_proven_complete()
                                    && copy.kind == ValueFlowRelationKind::Assignment
                                    && copy.transfer.is_some_and(|transfer| matches!(transfer.kind, TransferKind::AggregateCopy | TransferKind::Move { .. }))
                                    && matches!(&copy.source, ValueFlowEndpoint::Value(source) if source.id() == root.id())
                            })) => {}
                (
                    ValueFlowRelationKind::ContainerCollapse,
                    _,
                    ValueFlowEndpoint::Location(location),
                ) if matches!(location.path().root(),
                        crate::analyzer::semantic::AccessPathRoot::Allocation(allocation)
                            if snapshot.procedure().semantics().allocations().iter().any(|site|
                                site.id == allocation.id()
                                    && scalar_object_allocation(snapshot, index, site.result)))
                    || relation.collapse_read == Some(CollapseRead::Root)
                        && matches!(location.path().root(),
                            crate::analyzer::semantic::AccessPathRoot::Value(root)
                                if scalar_object_origin(snapshot, index, root.id())) => {}
                _ => unknown = true,
            }
        }
    }
    if unknown || !isolated {
        CallStorageSharing::Unknown
    } else {
        CallStorageSharing::Isolated
    }
}

fn has_proven_value_transfer(
    snapshot: &ValueFlowSnapshot,
    index: &CallStorageRelationIndex,
    value: ValueId,
) -> bool {
    index.incoming.get(&value).is_some_and(|relations| {
        relations.iter().any(|&relation_index| {
            let relation = &snapshot.relations()[relation_index];
            relation.is_proven_complete()
                && relation.kind == ValueFlowRelationKind::Assignment
                && relation.transfer.is_some_and(|transfer| {
                    matches!(
                        transfer.kind,
                        TransferKind::AggregateCopy | TransferKind::Move { .. }
                    )
                })
        })
    })
}

/// Follow only proven value copies to an object whose members cannot carry
/// addresses. A missing or mixed origin leaves a collapsed member unknown.
fn scalar_object_origin(
    snapshot: &ValueFlowSnapshot,
    index: &CallStorageRelationIndex,
    root: ValueId,
) -> bool {
    let mut pending = vec![(root, false)];
    let mut active = std::collections::HashSet::new();
    let mut done = std::collections::HashSet::new();
    let mut allocation = false;
    while let Some((value, exiting)) = pending.pop() {
        if exiting {
            active.remove(&value);
            done.insert(value);
            continue;
        }
        if done.contains(&value) {
            continue;
        }
        if !active.insert(value) {
            return false;
        }
        pending.push((value, true));
        if snapshot
            .procedure()
            .semantics()
            .value(value)
            .is_some_and(|row| row.kind == SemanticValueKind::Address)
        {
            return false;
        }
        let Some(relations) = index.incoming.get(&value) else {
            return false;
        };
        for &relation_index in relations {
            let relation = &snapshot.relations()[relation_index];
            if !relation.is_proven_complete() {
                return false;
            }
            match (relation.kind, relation.transfer, &relation.source) {
                (ValueFlowRelationKind::Allocation, _, _)
                    if scalar_object_allocation(snapshot, index, value) =>
                {
                    allocation = true;
                }
                (ValueFlowRelationKind::Assignment, None, ValueFlowEndpoint::Value(source)) => {
                    pending.push((source.id(), false));
                }
                (
                    ValueFlowRelationKind::Assignment,
                    Some(transfer),
                    ValueFlowEndpoint::Value(source),
                ) if transfer.kind == TransferKind::AggregateCopy => {
                    pending.push((source.id(), false));
                }
                _ => return false,
            }
        }
    }
    allocation
}

fn scalar_object_allocation(
    snapshot: &ValueFlowSnapshot,
    index: &CallStorageRelationIndex,
    value: ValueId,
) -> bool {
    let semantics = snapshot.procedure().semantics();
    let language = snapshot.procedure().artifact().key().language().language();
    let Some(knowledge) = crate::analyzer::semantic::languages::language_knowledge(language) else {
        return false;
    };
    let Some(allocation) = semantics
        .allocations()
        .iter()
        .find(|allocation| allocation.result == value && allocation.kind == AllocationKind::Object)
    else {
        return false;
    };
    // A partial struct update can store scalar fields while leaving an
    // omitted reference field unresolved. Its value-scoped initialization
    // gap is outside the relation projection, so check the snapshot itself.
    if semantics.logical_gaps().any(|logical| {
        let gap = logical.base;
        !snapshot.gap_is_discharged(logical.key())
            && match logical.subject() {
                SemanticGapSubject::Value(subject) if subject == value => {
                    gap.capability == SemanticCapability::FieldMemory
                        || gap.point == allocation.point
                }
                SemanticGapSubject::MemoryLocation(location)
                    if gap.capability == SemanticCapability::FieldMemory =>
                {
                    semantics.memory_location(location).is_some_and(|location| {
                        matches!(location.kind, MemoryLocationKind::Field { base, .. } if base == value)
                    })
                }
                _ => false,
            }
    }) {
        return false;
    }
    let construction_span = semantics
        .source_mapping(allocation.source)
        .expect("an allocation names its live source")
        .locator
        .anchor()
        .span();
    let mut fields = 0;
    // Go allocates at the composite literal's entry point and stores fields
    // at its terminal point. Both points retain that literal's source span.
    let Some(points) = index.construction_points.get(&construction_span) else {
        return false;
    };
    for &point_index in points {
        let point = &semantics.points()[point_index];
        for event in &point.events {
            if let SemanticEffect::MemoryStore {
                location,
                value: field_value,
                ..
            } = event.effect
                && let Some(location) = semantics.memory_location(location)
                && matches!(&location.kind, MemoryLocationKind::Field { base, .. } if *base == value)
            {
                let field_kind = semantics
                    .value(field_value)
                    .and_then(|field| match &field.kind {
                        SemanticValueKind::Boolean(_) => Some(ScalarObjectFieldKind::Boolean),
                        SemanticValueKind::UnsignedInteger(_)
                        | SemanticValueKind::SignedInteger(_)
                        | SemanticValueKind::FloatingPoint { .. } => {
                            Some(ScalarObjectFieldKind::Number)
                        }
                        SemanticValueKind::ConstantString(payload)
                            if knowledge.semantic_string_constant_value(payload).is_some() =>
                        {
                            Some(ScalarObjectFieldKind::String)
                        }
                        _ => None,
                    });
                if !field_kind.is_some_and(|kind| knowledge.scalar_object_field_is_copy(kind)) {
                    return false;
                }
                fields += 1;
            }
            if let SemanticEffect::ValueFlow { target, .. } = event.effect
                && target == value
            {
                return false;
            }
        }
    }
    fields > 0
}

impl CallArgumentEndpoint {
    pub fn location(value: ValueHandle, location: AccessPathAtPoint) -> Self {
        Self::Location {
            value,
            location: Box::new(location),
        }
    }

    pub fn value(&self) -> &ValueHandle {
        match self {
            Self::Value(value) | Self::Location { value, .. } => value,
        }
    }
}

/// Language-neutral argument passing semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CallPassingMode {
    Value,
    SharedReference,
    MutableReference,
    InputOutputReference,
    OutputReference,
    LanguageDefined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImplicitArgumentKind {
    Default,
    Implicit,
    LanguageDefined,
}

/// One member contributed by a syntactic call argument. Direct positional and
/// unnamed keyword arguments contribute `Whole`; named direct arguments and
/// spreads can contribute structured positional, keyword, or language-defined
/// members.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallArgumentMember {
    Whole,
    Positional(u32),
    Keyword(Box<str>),
    LanguageDefined(Box<str>),
}

/// One retained actual-to-formal mapping inside an argument group.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallArgumentMapping {
    source_index: u32,
    member: CallArgumentMember,
    actual: CallArgumentEndpoint,
    formal: ProcedurePortHandle,
    mode: CallPassingMode,
    conversion: Option<Result<Option<ValueTransfer>, ConversionUnknown>>,
}

impl CallArgumentMapping {
    pub fn new(
        source_index: u32,
        member: CallArgumentMember,
        actual: CallArgumentEndpoint,
        formal: ProcedurePortHandle,
        mode: CallPassingMode,
    ) -> Self {
        Self {
            source_index,
            member,
            actual,
            formal,
            mode,
            conversion: None,
        }
    }

    /// Conversion typing is independent of argument binding and runtime safety.
    /// A boxing transfer makes the formal the distinct wrapper value; the
    /// actual remains its payload dependence. It must not transport actual
    /// scalar facts or wrapper aliases into that formal.
    #[doc(hidden)]
    pub fn with_conversion(
        mut self,
        conversion: Result<Option<ValueTransfer>, ConversionUnknown>,
    ) -> Self {
        self.conversion = Some(conversion);
        self
    }

    /// None means this adapter has no conversion producer. A successful None
    /// proves no identity-separating adjustment; Err retains missing evidence
    /// independently of the actual/formal binding's proof and completeness.
    pub fn conversion(&self) -> Option<Result<Option<ValueTransfer>, ConversionUnknown>> {
        self.conversion
    }

    /// A proven identity-separating transfer, when available. Absence is not
    /// proof of identity: inspect `conversion()` for typed unknown evidence,
    /// or `preserves_reference_identity()` before transporting heap aliases.
    pub fn transfer(&self) -> Option<ValueTransfer> {
        self.conversion.and_then(Result::ok).flatten()
    }

    /// A conversion barrier or unknown adjustment cannot transport heap aliases.
    pub fn preserves_reference_identity(&self) -> bool {
        matches!(self.conversion, None | Some(Ok(None)))
    }

    pub const fn source_index(&self) -> u32 {
        self.source_index
    }

    pub fn member(&self) -> &CallArgumentMember {
        &self.member
    }

    pub fn actual(&self) -> &CallArgumentEndpoint {
        &self.actual
    }

    pub fn formal(&self) -> &ProcedurePortHandle {
        &self.formal
    }

    pub const fn mode(&self) -> CallPassingMode {
        self.mode
    }
}

/// Cardinality derived from group coverage and candidate proof. Callers cannot
/// assert an exact cardinality independently of the validated mapping set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArgumentCardinality {
    Exact(usize),
    Between { minimum: usize, maximum: usize },
    AtLeast(usize),
}

/// One evidence-backed group of argument sources and retained mappings.
///
/// The separate closure relation proves that an exhaustive group has no
/// omitted members. Keeping source indices even when no mapping is retained
/// represents an exact empty spread or an open/truncated unknown spread
/// without pretending that the syntactic actual disappeared.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallArgumentGroup {
    closure_relation: OracleRelationHandle,
    sources: Box<[u32]>,
    mappings: Box<[EvidenceBacked<CallArgumentMapping>]>,
    coverage: CandidateCoverage,
}

impl CallArgumentGroup {
    /// Sufficient borrowed content correspondence; grants no admission authority.
    /// Executable handles retain their exact artifact and interpretation equality.
    #[doc(hidden)]
    fn has_same_content_by(
        &self,
        other: &Self,
        same_relation: &impl Fn(&OracleRelationHandle, &OracleRelationHandle) -> bool,
    ) -> bool {
        let Self {
            closure_relation: l_closure_relation,
            sources: l_sources,
            mappings: l_mappings,
            coverage: l_coverage,
        } = self;
        let Self {
            closure_relation: r_closure_relation,
            sources: r_sources,
            mappings: r_mappings,
            coverage: r_coverage,
        } = other;

        same_relation(l_closure_relation, r_closure_relation)
            && l_sources == r_sources
            && l_mappings.len() == r_mappings.len()
            && l_mappings.iter().zip(r_mappings.iter()).all(|(a, b)| {
                a.value() == b.value()
                    && a.proof() == b.proof()
                    && a.completeness() == b.completeness()
                    && a.provenance().len() == b.provenance().len()
                    && a.provenance()
                        .iter()
                        .zip(b.provenance())
                        .all(|(x, y)| same_relation(x, y))
            })
            && l_coverage == r_coverage
    }
}

impl CallArgumentGroup {
    pub fn new<I, M>(
        call: &CallSiteHandle,
        closure_relation: OracleRelationHandle,
        sources: I,
        mappings: M,
        coverage: CandidateCoverage,
        limits: OracleLimits,
    ) -> Result<Self, OracleContractError>
    where
        I: IntoIterator<Item = u32>,
        M: IntoIterator<Item = EvidenceBacked<CallArgumentMapping>>,
    {
        let call_row = call
            .procedure()
            .semantics()
            .call_site(call.id())
            .expect("call-site handles are validated at construction");
        let entry_limit = limits.call_binding_entries();
        let source_limit = entry_limit.min(call_row.arguments.len());
        let sources = sources
            .into_iter()
            .take(source_limit.saturating_add(1))
            .collect::<Vec<_>>();
        if sources.len() > entry_limit {
            return Err(OracleContractError::LimitExceeded {
                dimension: "call_binding_entries",
                limit: entry_limit,
                attempted: sources.len(),
            });
        }
        if sources.len() > call_row.arguments.len() {
            return Err(OracleContractError::InvalidCallBinding(
                "argument group has more sources than the exact call",
            ));
        }
        if sources.is_empty() {
            return Err(OracleContractError::InvalidCallBinding(
                "argument group must name at least one syntactic source",
            ));
        }
        let mut unique_sources = std::collections::HashSet::new();
        if sources.iter().any(|source| !unique_sources.insert(*source)) {
            return Err(OracleContractError::InvalidCallBinding(
                "argument group repeats one syntactic source",
            ));
        }
        if sources
            .iter()
            .any(|source| call_row.arguments.get(*source as usize).is_none())
        {
            return Err(OracleContractError::InvalidCallBinding(
                "argument group names a source outside the exact call",
            ));
        }
        let remaining = entry_limit.saturating_sub(sources.len());
        let mappings = mappings
            .into_iter()
            .take(remaining.saturating_add(1))
            .collect::<Vec<_>>();
        if mappings.len() > remaining {
            return Err(OracleContractError::LimitExceeded {
                dimension: "call_binding_entries",
                limit: entry_limit,
                attempted: sources.len().saturating_add(mappings.len()),
            });
        }
        let mut unique_members = std::collections::HashSet::new();
        if mappings.iter().any(|mapping| {
            !unique_sources.contains(&mapping.value().source_index)
                || !unique_members
                    .insert((mapping.value().source_index, mapping.value().member.clone()))
        }) {
            return Err(OracleContractError::InvalidCallBinding(
                "argument mapping repeats or names an undeclared source member",
            ));
        }
        validate_retained_relation_arenas(
            std::iter::once(&closure_relation)
                .chain(mappings.iter().flat_map(OracleCandidate::provenance)),
            limits,
        )?;
        Ok(Self {
            closure_relation,
            sources: sources.into_boxed_slice(),
            mappings: mappings.into_boxed_slice(),
            coverage,
        })
    }

    pub fn closure_relation(&self) -> &OracleRelationHandle {
        &self.closure_relation
    }

    pub fn sources(&self) -> &[u32] {
        &self.sources
    }

    pub fn mappings(&self) -> &[EvidenceBacked<CallArgumentMapping>] {
        &self.mappings
    }

    pub const fn coverage(&self) -> CandidateCoverage {
        self.coverage
    }

    pub fn cardinality(&self) -> ArgumentCardinality {
        let proven = self
            .mappings
            .iter()
            .filter(|mapping| matches!(mapping.proof(), ProofStatus::Proven))
            .count();
        match self.coverage {
            CandidateCoverage::Exhaustive if proven == self.mappings.len() => {
                ArgumentCardinality::Exact(proven)
            }
            CandidateCoverage::Exhaustive => ArgumentCardinality::Between {
                minimum: proven,
                maximum: self.mappings.len(),
            },
            CandidateCoverage::Open | CandidateCoverage::Truncated => {
                ArgumentCardinality::AtLeast(proven)
            }
        }
    }
}

/// Query-time preparation of a deferred member invocation's written receiver.
/// The owning call supplies its exact receiver value and optional place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemberReceiverPreparation {
    Reference,
    AddressOfPlace,
    ByValue,
    CopyValue,
    CopyPointee,
}

/// One candidate-specific caller/callee boundary relation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CallBinding {
    Receiver {
        relation: OracleRelationHandle,
        actual: ValueHandle,
        formal: ProcedurePortHandle,
    },
    ArgumentGroup(CallArgumentGroup),
    ImplicitArgument {
        relation: OracleRelationHandle,
        formal_ordinal: u32,
        source: ValueHandle,
        formal: ProcedurePortHandle,
        kind: ImplicitArgumentKind,
    },
    NormalReturn {
        relation: OracleRelationHandle,
        formal: ProcedurePortHandle,
        result: ValueHandle,
    },
    ExceptionalReturn {
        relation: OracleRelationHandle,
        formal: ProcedurePortHandle,
        result: ValueHandle,
    },
}

impl CallBinding {
    fn content_relation(&self) -> &OracleRelationHandle {
        match self {
            Self::Receiver {
                relation,
                actual: _,
                formal: _,
            } => relation,
            Self::ArgumentGroup(group) => &group.closure_relation,
            Self::ImplicitArgument {
                relation,
                formal_ordinal: _,
                source: _,
                formal: _,
                kind: _,
            } => relation,
            Self::NormalReturn {
                relation,
                formal: _,
                result: _,
            } => relation,
            Self::ExceptionalReturn {
                relation,
                formal: _,
                result: _,
            } => relation,
        }
    }
    fn has_same_content_by(
        &self,
        other: &Self,
        same_relation: &impl Fn(&OracleRelationHandle, &OracleRelationHandle) -> bool,
    ) -> bool {
        match (self, other) {
            (
                Self::Receiver {
                    relation: l_relation,
                    actual: l_actual,
                    formal: l_formal,
                },
                Self::Receiver {
                    relation: r_relation,
                    actual: r_actual,
                    formal: r_formal,
                },
            ) => {
                same_relation(l_relation, r_relation)
                    && l_actual == r_actual
                    && l_formal == r_formal
            }
            (Self::ArgumentGroup(l), Self::ArgumentGroup(r)) => {
                l.has_same_content_by(r, same_relation)
            }
            (
                Self::ImplicitArgument {
                    relation: l_relation,
                    formal_ordinal: l_formal_ordinal,
                    source: l_source,
                    formal: l_formal,
                    kind: l_kind,
                },
                Self::ImplicitArgument {
                    relation: r_relation,
                    formal_ordinal: r_formal_ordinal,
                    source: r_source,
                    formal: r_formal,
                    kind: r_kind,
                },
            ) => {
                same_relation(l_relation, r_relation)
                    && l_formal_ordinal == r_formal_ordinal
                    && l_source == r_source
                    && l_formal == r_formal
                    && l_kind == r_kind
            }
            (
                Self::NormalReturn {
                    relation: l_relation,
                    formal: l_formal,
                    result: l_result,
                },
                Self::NormalReturn {
                    relation: r_relation,
                    formal: r_formal,
                    result: r_result,
                },
            ) => {
                same_relation(l_relation, r_relation)
                    && l_formal == r_formal
                    && l_result == r_result
            }
            (
                Self::ExceptionalReturn {
                    relation: l_relation,
                    formal: l_formal,
                    result: l_result,
                },
                Self::ExceptionalReturn {
                    relation: r_relation,
                    formal: r_formal,
                    result: r_result,
                },
            ) => {
                same_relation(l_relation, r_relation)
                    && l_formal == r_formal
                    && l_result == r_result
            }
            _ => false,
        }
    }
}

/// The caller or callee endpoint whose boundary mappings are requested.
#[derive(Debug, Clone, Copy)]
pub enum CallBindingPort<'a> {
    Actual(&'a ValueHandle),
    Formal(&'a ProcedurePortHandle),
    Result(&'a ValueHandle),
    Return(&'a ProcedurePortHandle),
}

/// A retained mapping, including its original proof and completeness evidence.
#[derive(Debug, Clone, Copy)]
pub enum CallBindingPortMapping<'a> {
    Binding(&'a CallBinding),
    Argument(&'a EvidenceBacked<CallArgumentMapping>),
}

/// Why a boundary cannot prove that an unmapped port has no flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallBindingPortIncomplete {
    LoneResultOfMultiResultCallee,
    OpenBinding,
    UnboundRequiredFormal,
    UnprovenEvidence,
    TruncatedBinding,
    /// A directly awaited lazy async body returns at the await's resume, not
    /// as the call's result, which is the constructed future (#18156). No
    /// native binding names that value; stored-partial-flow composition binds
    /// the return where the caller's partial flow delivers it.
    AwaitResumeDelivery,
    /// The call's result is awaited at once, but the callee is not a lazy
    /// async body the await activates (#18156): awaiting the returned
    /// coroutine or awaitable runs code no binding models.
    UnmodeledAwait,
}

/// A boundary step retains every mapping and its evidence. A port-specific
/// refusal can coexist with retained mappings; consumers must honor both.
#[derive(Debug)]
pub struct CallBindingPortStep<'a> {
    pub mappings: Vec<CallBindingPortMapping<'a>>,
    pub incomplete: Option<CallBindingPortIncomplete>,
}

#[derive(Debug, Clone, Copy)]
enum MappingIndex {
    Binding(usize),
    Argument(usize, usize),
}

#[derive(Debug, Default)]
struct PortIndex {
    actual: std::collections::HashMap<ValueHandle, Vec<MappingIndex>>,
    formal: std::collections::HashMap<ProcedurePortHandle, Vec<MappingIndex>>,
    result: std::collections::HashMap<ValueHandle, Vec<MappingIndex>>,
    returns: std::collections::HashMap<ProcedurePortHandle, Vec<MappingIndex>>,
}

// This is a derived cache; it must not contribute to binding identity.
#[derive(Debug, Default)]
struct PortIndexCache(
    std::sync::OnceLock<PortIndex>,
    std::sync::OnceLock<std::collections::HashSet<ProcedurePortHandle>>,
);
impl Clone for PortIndexCache {
    fn clone(&self) -> Self {
        Self::default()
    }
}
impl PartialEq for PortIndexCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for PortIndexCache {}
impl std::hash::Hash for PortIndexCache {
    fn hash<H: std::hash::Hasher>(&self, _: &mut H) {}
}

/// Actual/formal and return bindings for one exact dispatch candidate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CallBindings {
    call: CallSiteHandle,
    candidate: DispatchCandidate,
    context: OracleCallContext,
    bindings: Box<[CallBinding]>,
    coverage: CandidateCoverage,
    open_result: Option<(ValueId, CallBindingPortIncomplete)>,
    open_reasons: Vec<CallBindingPortIncomplete>,
    incomplete_formals: Option<Vec<ProcedurePortHandle>>,
    incomplete_actuals: Vec<ValueId>,
    port_index: PortIndexCache,
}

fn validate_call_binding_relation(
    relation: &OracleRelationHandle,
    owner: &OracleRelationOwner,
    first: &mut Option<OracleRelationHandle>,
    seen: &mut std::collections::HashSet<OracleRelationHandle>,
) -> Result<(), OracleContractError> {
    if relation.owner() != owner
        || relation.record().kind() != OracleRelationKind::CallBinding
        || relation.record().evidence().is_empty()
        || first
            .as_ref()
            .is_some_and(|first| !first.same_arena(relation))
        || !seen.insert(relation.clone())
    {
        return Err(OracleContractError::InvalidRelationIdentity);
    }
    if first.is_none() {
        *first = Some(relation.clone());
    }
    Ok(())
}

/// Return the variadic formal supplied as a whole by an exact final spread.
#[doc(hidden)]
pub fn exact_final_spread_formal(call: &CallSiteHandle, callee: &ProcedureHandle) -> Option<u32> {
    let caller = call.procedure();
    let language = caller.artifact().key().language().language();
    if language != callee.artifact().key().language().language()
        || !crate::analyzer::semantic::languages::language_knowledge(language)
            .is_some_and(|knowledge| knowledge.final_spread_is_variadic_value())
        || call
            .source_receiver_argument_index(callee.semantics())
            .is_some()
    {
        return None;
    }
    let arguments = &caller.semantics().call_site(call.id())?.arguments;
    let (last, preceding) = arguments.split_last()?;
    if last.keyword.is_some()
        || !matches!(
            last.expansion,
            CallArgumentExpansion::Spread(
                ArgumentDomain::Positional | ArgumentDomain::PositionalOrKeyword
            )
        )
        || !preceding.iter().all(|argument| {
            argument.keyword.is_none()
                && matches!(
                    argument.expansion,
                    CallArgumentExpansion::Direct(
                        ArgumentDomain::Positional | ArgumentDomain::PositionalOrKeyword
                    )
                )
        })
    {
        return None;
    }
    let mut formals = callee
        .semantics()
        .values()
        .iter()
        .filter_map(|value| {
            if let SemanticValueKind::Parameter {
                ordinal,
                multiplicity,
                passing_mode,
                ..
            } = &value.kind
            {
                Some((*ordinal, multiplicity, passing_mode))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    formals.sort_by_key(|(ordinal, _, _)| *ordinal);
    if formals.len() != arguments.len()
        || !formals[..preceding.len()]
            .iter()
            .all(|(_, multiplicity, mode)| {
                matches!(multiplicity, FormalMultiplicity::One) && mode.accepts_positional()
            })
    {
        return None;
    }
    let (ordinal, multiplicity, mode) = formals.last()?;
    (matches!(
        multiplicity,
        FormalMultiplicity::Rest(ArgumentDomain::Positional | ArgumentDomain::PositionalOrKeyword)
    ) && mode.accepts_positional())
    .then_some(*ordinal)
}

fn member_matches_expansion(
    expansion: &CallArgumentExpansion,
    member: &CallArgumentMember,
) -> bool {
    match (expansion, member) {
        (
            CallArgumentExpansion::Direct(_) | CallArgumentExpansion::LastFormal,
            CallArgumentMember::Whole,
        ) => true,
        (
            CallArgumentExpansion::Direct(ArgumentDomain::Keyword),
            CallArgumentMember::Keyword(_),
        ) => true,
        (
            CallArgumentExpansion::Spread(ArgumentDomain::Positional),
            CallArgumentMember::Positional(_),
        )
        | (
            CallArgumentExpansion::Spread(ArgumentDomain::Keyword),
            CallArgumentMember::Keyword(_),
        ) => true,
        (
            CallArgumentExpansion::Spread(ArgumentDomain::PositionalOrKeyword),
            CallArgumentMember::Positional(_) | CallArgumentMember::Keyword(_),
        ) => true,
        (
            CallArgumentExpansion::Spread(ArgumentDomain::LanguageDefined(expected)),
            CallArgumentMember::LanguageDefined(actual),
        ) => expected == actual,
        _ => false,
    }
}

fn rest_domain_accepts_mapping(
    rest: &ArgumentDomain,
    expansion: &CallArgumentExpansion,
    member: &CallArgumentMember,
) -> bool {
    let accepts_positional = matches!(
        rest,
        ArgumentDomain::Positional | ArgumentDomain::PositionalOrKeyword
    );
    let accepts_keyword = matches!(
        rest,
        ArgumentDomain::Keyword | ArgumentDomain::PositionalOrKeyword
    );
    match (expansion, member) {
        (CallArgumentExpansion::Direct(ArgumentDomain::Positional), CallArgumentMember::Whole) => {
            accepts_positional
        }
        (CallArgumentExpansion::Direct(ArgumentDomain::Keyword), CallArgumentMember::Whole) => {
            accepts_keyword
        }
        (
            CallArgumentExpansion::Direct(ArgumentDomain::Keyword),
            CallArgumentMember::Keyword(_),
        ) => accepts_keyword,
        (
            CallArgumentExpansion::Direct(ArgumentDomain::PositionalOrKeyword),
            CallArgumentMember::Whole,
        ) => accepts_positional || accepts_keyword,
        (
            CallArgumentExpansion::Direct(ArgumentDomain::LanguageDefined(actual)),
            CallArgumentMember::Whole,
        )
        | (
            CallArgumentExpansion::Spread(ArgumentDomain::LanguageDefined(actual)),
            CallArgumentMember::LanguageDefined(_),
        ) => matches!(rest, ArgumentDomain::LanguageDefined(expected) if expected == actual),
        (CallArgumentExpansion::Spread(_), CallArgumentMember::Positional(_)) => accepts_positional,
        (CallArgumentExpansion::Spread(_), CallArgumentMember::Keyword(_)) => accepts_keyword,
        _ => false,
    }
}

fn validate_argument_endpoint(
    actual: &CallArgumentEndpoint,
    mode: CallPassingMode,
    caller: &ProcedureHandle,
    call_point: ProgramPointId,
    context: &OracleCallContext,
) -> Result<(), OracleContractError> {
    require_same_procedure(actual.value().procedure(), caller)?;
    if let CallArgumentEndpoint::Location { location, .. } = actual {
        require_same_procedure(location.point().procedure(), caller)?;
        if location.point().id() != call_point
            || location.phase() != ObservationPhase::BeforeEffects
            || location.context() != context
        {
            return Err(OracleContractError::InvalidCallBinding(
                "reference argument locations must be observed immediately before the call effects",
            ));
        }
        if !matches!(
            mode,
            CallPassingMode::SharedReference
                | CallPassingMode::MutableReference
                | CallPassingMode::InputOutputReference
                | CallPassingMode::OutputReference
                | CallPassingMode::LanguageDefined
        ) {
            return Err(OracleContractError::InvalidCallBinding(
                "location arguments require a reference-capable passing mode",
            ));
        }
    } else if matches!(
        mode,
        CallPassingMode::MutableReference
            | CallPassingMode::InputOutputReference
            | CallPassingMode::OutputReference
    ) {
        return Err(OracleContractError::InvalidCallBinding(
            "mutable/output argument modes require a caller location",
        ));
    }
    Ok(())
}

/// The result passed to a constructor and returned to the caller. A call
/// constructs when it has allocation evidence, or when it is a plain or
/// module-qualified call to a resolved constructor with unspecified dispatch.
/// Share this interpretation between producer and validator. Some adapters
/// cannot lower a cross-file class call as an allocation. An initializer called
/// through such an alias remains indistinguishable from a class call until
/// dispatch retains that origin.
#[doc(hidden)]
pub fn constructor_call_result(
    caller: &ProcedureSemantics,
    call: &SemanticCallSite,
    callee: &ProcedureSemantics,
) -> Option<ValueId> {
    use crate::analyzer::semantic::ir::CallableReferenceKind;
    if callee.kind() != ProcedureKind::Constructor {
        return None;
    }
    let result = call.result?;
    if caller
        .allocations()
        .iter()
        .any(|site| site.result == result)
    {
        return Some(result);
    }
    let reference = caller.proven_callee_reference(call.id);
    let binding =
        reference.and_then(|reference| caller.caller_receiver_binding_for(call.id, reference));
    let module_qualified = matches!(
        (call.receiver, binding),
        (Some(receiver), Some(CallerReceiverBinding::ModuleQualified(qualifier))) if receiver == qualifier
    );
    let plain_call = call.receiver.is_none()
        && matches!(binding, None | Some(CallerReceiverBinding::Absent))
        && matches!(
            reference.map(|reference| reference.kind),
            None | Some(
                CallableReferenceKind::Function
                    | CallableReferenceKind::Lambda
                    | CallableReferenceKind::Constructor
                    | CallableReferenceKind::UnboundMethod
                    | CallableReferenceKind::ModuleQualified { .. }
            )
        );
    if !(plain_call || module_qualified) {
        return None;
    }
    let candidates = caller.call_gap_candidates(call);
    // Special dispatch is never constructing, whatever the target gap kind.
    if candidates.iter().map(|gap| gap.base).any(|gap| {
        gap.point == call.point
            && gap.subject == SemanticGapSubject::CallSite(call.id)
            && gap.capability == SemanticCapability::Calls
            && gap.dispatch == crate::analyzer::semantic::ir::CallTargetDispatch::Special
    }) {
        return None;
    }
    use crate::analyzer::semantic::ir::{CallTargetDispatch, SemanticGapKind, SemanticGapSubject};
    let unique = |subject, capability| {
        let mut matches = candidates.iter().map(|gap| gap.base).filter(|gap| {
            gap.kind == SemanticGapKind::Unknown
                && gap.point == call.point
                && gap.subject == subject
                && gap.capability == capability
        });
        let found = matches.next()?;
        matches.next().is_none().then_some(found)
    };
    let pair = unique(
        SemanticGapSubject::CallSite(call.id),
        SemanticCapability::Calls,
    )
    .zip(unique(
        SemanticGapSubject::Value(call.callee),
        SemanticCapability::CallableReferences,
    ));
    pair.is_none_or(|(gap, _)| gap.dispatch == CallTargetDispatch::Unspecified)
        .then_some(result)
}

impl CallBindings {
    /// Sufficient borrowed content correspondence; grants no admission authority.
    /// Executable handles retain their exact artifact and interpretation equality.
    #[doc(hidden)]
    pub fn has_same_content(&self, other: &Self) -> bool {
        self.has_same_content_by(other, &DispatchCandidate::has_same_content)
    }

    /// Compare binding contents with an independently justified candidate predicate.
    /// Reusing dispatch arena content requires actual own-arena membership on
    /// both sides; independently resealed candidates still need full comparison.
    /// This comparison grants no admission authority.
    #[doc(hidden)]
    pub fn has_same_content_by(
        &self,
        other: &Self,
        same_candidate: &impl Fn(&DispatchCandidate, &DispatchCandidate) -> bool,
    ) -> bool {
        let Self {
            call: l_call,
            candidate: l_candidate,
            context: l_context,
            bindings: l_bindings,
            coverage: l_coverage,
            open_result: l_open_result,
            open_reasons: l_open_reasons,
            incomplete_formals: l_incomplete_formals,
            incomplete_actuals: l_incomplete_actuals,
            port_index: _,
        } = self;
        let Self {
            call: r_call,
            candidate: r_candidate,
            context: r_context,
            bindings: r_bindings,
            coverage: r_coverage,
            open_result: r_open_result,
            open_reasons: r_open_reasons,
            incomplete_formals: r_incomplete_formals,
            incomplete_actuals: r_incomplete_actuals,
            port_index: _,
        } = other;

        l_call == r_call
            && same_candidate(l_candidate, r_candidate)
            && l_context == r_context
            && l_bindings.len() == r_bindings.len()
            && match (l_bindings.first(), r_bindings.first()) {
                (None, None) => true,
                (Some(l), Some(r)) => {
                    let left = l.content_relation();
                    let right = r.content_relation();
                    left.has_same_arena_content(right)
                        && l_bindings.iter().zip(r_bindings.iter()).all(|(a, b)| {
                            a.has_same_content_by(b, &|x, y| {
                                x.same_arena(left) && y.same_arena(right) && x.id() == y.id()
                            })
                        })
                }
                _ => false,
            }
            && l_coverage == r_coverage
            && l_open_result == r_open_result
            && l_open_reasons == r_open_reasons
            && l_incomplete_formals == r_incomplete_formals
            && l_incomplete_actuals == r_incomplete_actuals
    }
}

impl CallBindings {
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn retention_census_for_test(
        &self,
        census: &mut brokk_bifrost_core::retention_census::RetentionCensus<'_>,
        family: &'static str,
    ) {
        use crate::analyzer::semantic::oracle::retained::{
            RetainedNode, visit_retained_allocations_from_roots,
        };

        let mut roots = vec![
            RetainedNode::Procedure(self.call().procedure()),
            RetainedNode::CallContext(self.context()),
            RetainedNode::Procedure(self.candidate().target()),
        ];
        for target in self.candidate().excluded_targets() {
            roots.push(RetainedNode::Procedure(target));
        }
        for relation in self.candidate().provenance() {
            roots.push(RetainedNode::Relation(relation));
        }
        for binding in self.bindings() {
            match binding {
                CallBinding::Receiver {
                    relation,
                    actual,
                    formal,
                } => {
                    roots.push(RetainedNode::Relation(relation));
                    roots.push(RetainedNode::Procedure(actual.procedure()));
                    roots.push(RetainedNode::Procedure(formal.procedure()));
                }
                CallBinding::ImplicitArgument {
                    relation,
                    source,
                    formal,
                    ..
                } => {
                    roots.push(RetainedNode::Relation(relation));
                    roots.push(RetainedNode::Procedure(source.procedure()));
                    roots.push(RetainedNode::Procedure(formal.procedure()));
                }
                CallBinding::NormalReturn {
                    relation,
                    formal,
                    result,
                }
                | CallBinding::ExceptionalReturn {
                    relation,
                    formal,
                    result,
                } => {
                    roots.push(RetainedNode::Relation(relation));
                    roots.push(RetainedNode::Procedure(formal.procedure()));
                    roots.push(RetainedNode::Procedure(result.procedure()));
                }
                CallBinding::ArgumentGroup(group) => {
                    roots.push(RetainedNode::Relation(&group.closure_relation));
                    for mapping in group.mappings() {
                        for relation in mapping.provenance() {
                            roots.push(RetainedNode::Relation(relation));
                        }
                        roots.extend([
                            RetainedNode::Procedure(mapping.value().actual().value().procedure()),
                            RetainedNode::Procedure(mapping.value().formal().procedure()),
                        ]);
                    }
                }
            }
        }
        visit_retained_allocations_from_roots(roots, census, family);
    }

    pub fn new<I>(
        call: CallSiteHandle,
        candidate: &DispatchCandidate,
        context: OracleCallContext,
        bindings: I,
        coverage: CandidateCoverage,
        limits: OracleLimits,
    ) -> Result<Self, OracleContractError>
    where
        I: IntoIterator<Item = CallBinding>,
    {
        Self::new_with_open_result(call, candidate, context, bindings, coverage, None, limits)
    }

    /// Construct a binding set with an explicitly incomplete caller result.
    #[doc(hidden)]
    pub fn new_with_open_result<I>(
        call: CallSiteHandle,
        candidate: &DispatchCandidate,
        context: OracleCallContext,
        bindings: I,
        coverage: CandidateCoverage,
        open_result: Option<(ValueId, CallBindingPortIncomplete)>,
        limits: OracleLimits,
    ) -> Result<Self, OracleContractError>
    where
        I: IntoIterator<Item = CallBinding>,
    {
        candidate.validate_for_call(&call)?;
        let bindings = collect_bounded(
            bindings,
            limits.call_binding_entries(),
            "call_binding_entries",
        )?;
        let retained_entries = bindings.iter().fold(bindings.len(), |total, binding| {
            let CallBinding::ArgumentGroup(group) = binding else {
                return total;
            };
            total
                .saturating_add(group.sources().len())
                .saturating_add(group.mappings().len())
        });
        if retained_entries > limits.call_binding_entries() {
            return Err(OracleContractError::LimitExceeded {
                dimension: "call_binding_entries",
                limit: limits.call_binding_entries(),
                attempted: retained_entries,
            });
        }
        let callee = candidate.target().clone();
        let caller = call.procedure();
        let call_row = caller
            .semantics()
            .call_site(call.id())
            .expect("call-site handles are validated at construction");
        if open_result.is_some_and(|(value, _)| call_row.result != Some(value)) {
            return Err(OracleContractError::InvalidCallBinding(
                "an open result must name the caller's lone result",
            ));
        }
        let constructed_result =
            constructor_call_result(caller.semantics(), call_row, callee.semantics()).filter(
                |_| {
                    callee.semantics().properties().construction_return
                        == crate::analyzer::semantic::ir::ConstructionReturn::PreservesAllocation
                },
            );
        let relation_owner = OracleRelationOwner::CallBinding {
            call: call.clone(),
            callee: callee.clone(),
            context: context.clone(),
        };
        let mut relation_ids = std::collections::HashSet::new();
        let mut first_relation = None;
        let mut actual_sources = std::collections::HashSet::new();
        let mut formal_bindings = std::collections::HashSet::new();
        let mut formal_mapping_counts = std::collections::HashMap::<u32, usize>::new();
        let mut implicit_formals = std::collections::HashSet::new();
        let caller_receiver_binding = caller.semantics().proven_caller_receiver_binding(call.id());
        let mut has_receiver = false;
        let mut normal_return_bindings = std::collections::HashSet::new();
        let mut has_exceptional_return = false;
        let mut has_open_group = false;
        let mut has_truncated_group = false;
        for binding in &bindings {
            match binding {
                CallBinding::Receiver {
                    relation,
                    actual,
                    formal,
                } => {
                    validate_call_binding_relation(
                        relation,
                        &relation_owner,
                        &mut first_relation,
                        &mut relation_ids,
                    )?;
                    if !relation.record().is_proven_complete() {
                        return Err(OracleContractError::InvalidRelationQuality);
                    }
                    require_same_procedure(actual.procedure(), caller)?;
                    require_same_procedure(formal.procedure(), &callee)?;
                    // A call that spells a receiver operand binds exactly that
                    // operand. An unbound method accounts for its receiver in
                    // an argument group. Other receiverless calls can bind a
                    // class qualifier or structurally proven implicit actuals: the caller's own
                    // dispatch receiver (a bare call between members of one
                    // declaring type dispatches on `this`), or -- a
                    // constructor call, `new Type(...)`, which spells no
                    // receiver syntax at all -- the exact object this call's
                    // own `result` allocated (#2574: the constructor's own
                    // `this` can only ever be the object being constructed).
                    let receiver_actual_matches = match (call_row.receiver, caller_receiver_binding)
                    {
                        (
                            Some(receiver),
                            Some(CallerReceiverBinding::ModuleQualified(qualifier)),
                        ) if receiver == qualifier => {
                            constructor_call_result(
                                caller.semantics(),
                                call_row,
                                callee.semantics(),
                            ) == Some(actual.id())
                        }
                        (Some(_), Some(CallerReceiverBinding::ModuleQualified(_))) => false,
                        (Some(receiver), _) => receiver == actual.id(),
                        (None, _)
                            if call
                                .source_receiver_argument_index(callee.semantics())
                                .is_some() =>
                        {
                            false
                        }
                        (None, _) => {
                            (matches!(caller_receiver_binding,
                                Some(CallerReceiverBinding::TypeQualified(qualifier))
                                    if qualifier == actual.id())
                                && callee.semantics().properties().receiver_binding
                                    == ProcedureReceiverBinding::Class)
                                || caller.semantics().value(actual.id()).is_some_and(|row| {
                                    matches!(
                                        row.kind,
                                        SemanticValueKind::Receiver { dispatch: true, .. }
                                    )
                                })
                                || constructor_call_result(
                                    caller.semantics(),
                                    call_row,
                                    callee.semantics(),
                                ) == Some(actual.id())
                        }
                    };
                    if !receiver_actual_matches || formal.kind() != ProcedurePortKind::Receiver {
                        return Err(OracleContractError::InvalidCallBinding(
                            "receiver binding does not match the call receiver and callee receiver port",
                        ));
                    }
                    if has_receiver {
                        return Err(OracleContractError::InvalidCallBinding(
                            "call binding contains more than one receiver relation",
                        ));
                    }
                    has_receiver = true;
                }
                CallBinding::ArgumentGroup(group) => {
                    validate_call_binding_relation(
                        group.closure_relation(),
                        &relation_owner,
                        &mut first_relation,
                        &mut relation_ids,
                    )?;
                    if group.coverage().is_exhaustive()
                        && !group.closure_relation().record().is_proven_complete()
                    {
                        return Err(OracleContractError::InvalidRelationQuality);
                    }
                    has_open_group |= group.coverage() == CandidateCoverage::Open;
                    has_truncated_group |= group.coverage().is_truncated();
                    for source_index in group.sources() {
                        let Some(argument) = call_row.arguments.get(*source_index as usize) else {
                            return Err(OracleContractError::InvalidCallBinding(
                                "argument group names a source outside the exact call",
                            ));
                        };
                        if !actual_sources.insert(*source_index) {
                            return Err(OracleContractError::InvalidCallBinding(
                                "one syntactic argument source appears in multiple groups",
                            ));
                        }
                        let has_mapping = group
                            .mappings()
                            .iter()
                            .any(|mapping| mapping.value().source_index == *source_index);
                        if group.coverage().is_exhaustive()
                            && !argument.expansion.is_spread()
                            && !has_mapping
                        {
                            return Err(OracleContractError::InvalidCallBinding(
                                "an exhaustive direct-argument group omits its mapping",
                            ));
                        }
                    }
                    for backed_mapping in group.mappings() {
                        if backed_mapping.provenance().is_empty() {
                            return Err(OracleContractError::InvalidRelationIdentity);
                        }
                        for relation in backed_mapping.provenance() {
                            validate_call_binding_relation(
                                relation,
                                &relation_owner,
                                &mut first_relation,
                                &mut relation_ids,
                            )?;
                            if !relation.record().supports_quality(
                                backed_mapping.proof(),
                                backed_mapping.completeness(),
                            ) {
                                return Err(OracleContractError::InvalidRelationQuality);
                            }
                        }
                        let mapping = backed_mapping.value();
                        let argument = call_row
                            .arguments
                            .get(mapping.source_index as usize)
                            .expect("group sources were validated above");
                        validate_argument_endpoint(
                            &mapping.actual,
                            mapping.mode,
                            caller,
                            call_row.point,
                            &context,
                        )?;
                        require_same_procedure(mapping.formal.procedure(), &callee)?;
                        let exact_whole_spread = mapping.member == CallArgumentMember::Whole
                            && mapping.source_index as usize + 1 == call_row.arguments.len()
                            && matches!(mapping.formal.kind(), ProcedurePortKind::Parameter { ordinal }
                                if exact_final_spread_formal(&call, &callee) == Some(ordinal));
                        if argument.value != mapping.actual.value().id()
                            || !(exact_whole_spread
                                || member_matches_expansion(&argument.expansion, &mapping.member))
                        {
                            return Err(OracleContractError::InvalidCallBinding(
                                "argument mapping does not match the call source expansion",
                            ));
                        }
                        if mapping.formal.kind() == ProcedurePortKind::Receiver {
                            if has_receiver
                                || call
                                    .source_receiver_argument_index(callee.semantics())
                                    .is_none()
                                || !matches!(
                                    argument.expansion,
                                    CallArgumentExpansion::Direct(
                                        ArgumentDomain::Positional
                                            | ArgumentDomain::PositionalOrKeyword
                                    )
                                )
                                || call_row.arguments[..mapping.source_index as usize]
                                    .iter()
                                    .any(|source| {
                                        matches!(
                                            source.expansion,
                                            CallArgumentExpansion::Direct(
                                                ArgumentDomain::Positional
                                                    | ArgumentDomain::PositionalOrKeyword
                                            ) | CallArgumentExpansion::Spread(
                                                ArgumentDomain::Positional
                                                    | ArgumentDomain::PositionalOrKeyword
                                            )
                                        )
                                    })
                            {
                                return Err(OracleContractError::InvalidCallBinding(
                                    "receiver argument does not match an unbound method's first positional actual",
                                ));
                            }
                            has_receiver = true;
                            continue;
                        }
                        let ProcedurePortKind::Parameter { ordinal } = mapping.formal.kind() else {
                            return Err(OracleContractError::InvalidCallBinding(
                                "argument mapping does not name a callee parameter or receiver port",
                            ));
                        };
                        if matches!(argument.expansion, CallArgumentExpansion::LastFormal) {
                            let last = callee
                                .semantics()
                                .values()
                                .iter()
                                .filter_map(|value| {
                                    if let SemanticValueKind::Parameter {
                                        ordinal,
                                        multiplicity,
                                        ..
                                    } = &value.kind
                                    {
                                        Some((*ordinal, multiplicity))
                                    } else {
                                        None
                                    }
                                })
                                .max_by_key(|(ordinal, _)| *ordinal);
                            if !matches!(last, Some((last_ordinal, FormalMultiplicity::One)) if last_ordinal == ordinal)
                            {
                                return Err(OracleContractError::InvalidCallBinding(
                                    "last-formal argument does not bind the last ordinary one formal",
                                ));
                            }
                        }
                        let multiplicity = mapping
                            .formal
                            .formal_multiplicity()
                            .expect("validated parameter port has multiplicity");
                        if implicit_formals.contains(&ordinal) {
                            return Err(OracleContractError::InvalidCallBinding(
                                "argument mapping conflicts with an implicit formal binding",
                            ));
                        }
                        let count = formal_mapping_counts.entry(ordinal).or_default();
                        match multiplicity {
                            FormalMultiplicity::One if *count > 0 => {
                                return Err(OracleContractError::InvalidCallBinding(
                                    "call binding maps one non-rest formal more than once",
                                ));
                            }
                            // A language-defined argument, such as a Ruby
                            // literal block, binds only to a rest formal that
                            // declares the same language-defined domain.
                            FormalMultiplicity::One
                                if matches!(
                                    argument.expansion.domain(),
                                    Some(ArgumentDomain::LanguageDefined(_))
                                ) =>
                            {
                                return Err(OracleContractError::InvalidCallBinding(
                                    "a language-defined argument cannot map to a single ordinary formal",
                                ));
                            }
                            FormalMultiplicity::Rest(domain)
                                if !exact_whole_spread
                                    && !rest_domain_accepts_mapping(
                                        domain,
                                        &argument.expansion,
                                        &mapping.member,
                                    ) =>
                            {
                                return Err(OracleContractError::InvalidCallBinding(
                                    "argument member domain is incompatible with the rest formal",
                                ));
                            }
                            FormalMultiplicity::One | FormalMultiplicity::Rest(_) => {}
                        }
                        *count = count.saturating_add(1);
                        formal_bindings.insert(ordinal);
                    }
                }
                CallBinding::ImplicitArgument {
                    relation,
                    formal_ordinal,
                    source,
                    formal,
                    ..
                } => {
                    validate_call_binding_relation(
                        relation,
                        &relation_owner,
                        &mut first_relation,
                        &mut relation_ids,
                    )?;
                    if !relation.record().is_proven_complete() {
                        return Err(OracleContractError::InvalidRelationQuality);
                    }
                    require_same_procedure(formal.procedure(), &callee)?;
                    if source.procedure() != caller && source.procedure() != &callee {
                        return Err(OracleContractError::CrossProcedure);
                    }
                    if let SemanticValueKind::DefaultArgument { ordinal } = source
                        .procedure()
                        .semantics()
                        .value(source.id())
                        .expect("a value handle names a live value")
                        .kind
                        && (source.procedure() != &callee || ordinal != *formal_ordinal)
                    {
                        return Err(OracleContractError::InvalidCallBinding(
                            "saved default does not name its callee parameter",
                        ));
                    }
                    if formal.kind()
                        != (ProcedurePortKind::Parameter {
                            ordinal: *formal_ordinal,
                        })
                        || formal_bindings.contains(formal_ordinal)
                        || !implicit_formals.insert(*formal_ordinal)
                    {
                        return Err(OracleContractError::InvalidCallBinding(
                            "implicit argument does not name one unbound callee parameter",
                        ));
                    }
                    formal_bindings.insert(*formal_ordinal);
                }
                CallBinding::NormalReturn {
                    relation,
                    formal,
                    result,
                } => {
                    validate_call_binding_relation(
                        relation,
                        &relation_owner,
                        &mut first_relation,
                        &mut relation_ids,
                    )?;
                    if !relation.record().is_proven_complete() {
                        return Err(OracleContractError::InvalidRelationQuality);
                    }
                    require_same_procedure(formal.procedure(), &callee)?;
                    require_same_procedure(result.procedure(), caller)?;
                    if open_result.is_some_and(|(value, _)| value == result.id()) {
                        return Err(OracleContractError::InvalidCallBinding(
                            "an open result cannot retain a normal-return binding",
                        ));
                    }
                    if Some(result.id()) == constructed_result {
                        return Err(OracleContractError::InvalidCallBinding(
                            "a construction result cannot be bound to its initializer return",
                        ));
                    }
                    let return_matches = match formal.kind() {
                        ProcedurePortKind::NormalReturn => call_row.result == Some(result.id()),
                        ProcedurePortKind::IndexedNormalReturn { ordinal } => {
                            !call_row.normal_results.is_empty()
                                && call_row.normal_result(ordinal as usize) == Some(result.id())
                        }
                        _ => false,
                    };
                    if !return_matches {
                        return Err(OracleContractError::InvalidCallBinding(
                            "normal-return binding does not match the call result and callee return port",
                        ));
                    }
                    if !normal_return_bindings.insert(formal.kind()) {
                        return Err(OracleContractError::InvalidCallBinding(
                            "call binding contains more than one relation for one normal-return port",
                        ));
                    }
                }
                CallBinding::ExceptionalReturn {
                    relation,
                    formal,
                    result,
                } => {
                    validate_call_binding_relation(
                        relation,
                        &relation_owner,
                        &mut first_relation,
                        &mut relation_ids,
                    )?;
                    if !relation.record().is_proven_complete() {
                        return Err(OracleContractError::InvalidRelationQuality);
                    }
                    require_same_procedure(formal.procedure(), &callee)?;
                    require_same_procedure(result.procedure(), caller)?;
                    if call_row.thrown != Some(result.id())
                        || formal.kind() != ProcedurePortKind::ExceptionalReturn
                    {
                        return Err(OracleContractError::InvalidCallBinding(
                            "exceptional-return binding does not match the call thrown value and callee exceptional port",
                        ));
                    }
                    if has_exceptional_return {
                        return Err(OracleContractError::InvalidCallBinding(
                            "call binding contains more than one exceptional-return relation",
                        ));
                    }
                    has_exceptional_return = true;
                }
            }
        }
        if has_truncated_group && coverage != CandidateCoverage::Truncated {
            return Err(OracleContractError::InvalidCallBinding(
                "a truncated argument group requires truncated call-binding coverage",
            ));
        }
        if has_open_group && coverage.is_exhaustive() {
            return Err(OracleContractError::InvalidCallBinding(
                "an open argument group cannot support exhaustive call bindings",
            ));
        }
        if coverage.is_exhaustive() {
            let all_actuals_bound =
                (0..call_row.arguments.len()).all(|index| actual_sources.contains(&(index as u32)));
            let all_formals_bound = callee
                .semantics()
                .values()
                .iter()
                .filter_map(|value| match &value.kind {
                    SemanticValueKind::Parameter {
                        ordinal,
                        multiplicity: FormalMultiplicity::One,
                        ..
                    } => Some(*ordinal),
                    _ => None,
                })
                .all(|ordinal| formal_bindings.contains(&ordinal));
            let receiver_bound = !callee
                .semantics()
                .values()
                .iter()
                .any(|value| matches!(value.kind, SemanticValueKind::Receiver { .. }))
                || has_receiver;
            let returns_bound = if call_row.normal_results.is_empty() {
                call_row.result.is_none()
                    || (callee.semantics().has_indexed_normal_return()
                        && call_row.result.is_some_and(|result| {
                            !caller.semantics().value_is_structurally_used(result)
                        }))
                    || open_result.is_some()
                    || call_row.result == constructed_result
                    || normal_return_bindings.contains(&ProcedurePortKind::NormalReturn)
            } else {
                call_row
                    .normal_results
                    .iter()
                    .enumerate()
                    .all(|(ordinal, result)| {
                        Some(*result) == constructed_result
                            || normal_return_bindings.contains(
                                &ProcedurePortKind::IndexedNormalReturn {
                                    ordinal: ordinal as u32,
                                },
                            )
                    })
            };
            let throws_bound = call_row.thrown.is_none() || has_exceptional_return;
            if !all_actuals_bound
                || !all_formals_bound
                || !receiver_bound
                || !returns_bound
                || !throws_bound
            {
                return Err(OracleContractError::InvalidCallBinding(
                    "exhaustive call bindings omit an actual, formal, receiver, or return relation",
                ));
            }
        }
        validate_retained_relation_arenas(
            candidate.provenance().iter().chain(relation_ids.iter()),
            limits,
        )?;
        Ok(Self {
            call,
            candidate: candidate.clone(),
            context,
            bindings: bindings.into_boxed_slice(),
            coverage,
            open_result,
            open_reasons: Vec::new(),
            incomplete_formals: None,
            incomplete_actuals: Vec::new(),
            port_index: PortIndexCache::default(),
        })
    }

    /// Full retained binding children beneath the enclosing inline value.
    #[doc(hidden)]
    pub fn retained_allocations(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.owned_slice(self.bindings.as_ref());
        census.owned_vec(&self.open_reasons);
        census.owned_vec(&self.incomplete_actuals);
        if let Some(formals) = &self.incomplete_formals {
            census.owned_vec(formals);
            for formal in formals {
                census.procedure(formal.procedure());
            }
            let affected = self
                .port_index
                .1
                .get_or_init(|| formals.iter().cloned().collect());
            census.hash_set(affected);
        }
        // Populate before admission so later port lookups cannot add uncharged memory.
        let index = self.port_index();
        census.map(&index.actual);
        census.map(&index.formal);
        census.map(&index.result);
        census.map(&index.returns);
        for mappings in index
            .actual
            .values()
            .chain(index.formal.values())
            .chain(index.result.values())
            .chain(index.returns.values())
        {
            census.owned_vec(mappings);
        }
        for binding in self.bindings() {
            if let CallBinding::ArgumentGroup(group) = binding {
                census.owned_slice(group.sources.as_ref());
                census.owned_slice(group.mappings.as_ref());
                for mapping in group.mappings() {
                    census.owned_slice(mapping.provenance());
                    census.exclusive(mapping.proof().retained_heap_bytes());
                    census.exclusive(mapping.completeness().retained_heap_bytes());
                    match &mapping.value().member {
                        CallArgumentMember::Keyword(name)
                        | CallArgumentMember::LanguageDefined(name) => {
                            census.owned_slice(name.as_bytes());
                        }
                        _ => {}
                    }
                    if let CallArgumentEndpoint::Location { location, .. } = &mapping.value().actual
                        && census.owned_box(location.as_ref())
                    {
                        location.path().retained_artifacts(census);
                        census.context(location.context());
                        census.procedure(location.point().procedure());
                    }
                }
            }
        }
        self.retained_artifacts(census);
    }

    /// Heap owned by the port lookup cache and incomplete binding metadata.
    #[doc(hidden)]
    pub fn retained_port_index_bytes(&self) -> usize {
        use crate::analyzer::semantic::service::retained_hash_table_bytes;
        fn map_bytes<K>(map: &std::collections::HashMap<K, Vec<MappingIndex>>) -> usize {
            retained_hash_table_bytes::<(K, Vec<MappingIndex>)>(map.capacity()).saturating_add(
                map.values()
                    .map(|v| {
                        v.capacity()
                            .saturating_mul(std::mem::size_of::<MappingIndex>())
                    })
                    .fold(0usize, usize::saturating_add),
            )
        }
        let index = self.port_index();
        let mut bytes = map_bytes(&index.actual)
            .saturating_add(map_bytes(&index.formal))
            .saturating_add(map_bytes(&index.result))
            .saturating_add(map_bytes(&index.returns))
            .saturating_add(
                self.open_reasons
                    .capacity()
                    .saturating_mul(std::mem::size_of::<CallBindingPortIncomplete>()),
            );
        bytes = bytes.saturating_add(
            self.incomplete_actuals
                .capacity()
                .saturating_mul(std::mem::size_of::<ValueId>()),
        );
        if let Some(formals) = &self.incomplete_formals {
            let affected = self
                .port_index
                .1
                .get_or_init(|| formals.iter().cloned().collect());
            bytes = bytes
                .saturating_add(
                    formals
                        .capacity()
                        .saturating_mul(std::mem::size_of::<ProcedurePortHandle>()),
                )
                .saturating_add(retained_hash_table_bytes::<ProcedurePortHandle>(
                    affected.capacity(),
                ));
        }
        bytes
    }

    #[doc(hidden)]
    pub fn retained_artifacts(
        &self,
        census: &mut impl crate::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        census.procedure(self.call().procedure());
        census.context(self.context());
        self.candidate.retained_artifacts(census);
        for binding in self.bindings() {
            match binding {
                CallBinding::Receiver {
                    relation,
                    actual,
                    formal,
                } => {
                    relation.retained_artifacts(census);
                    census.procedure(actual.procedure());
                    census.procedure(formal.procedure());
                }
                CallBinding::ImplicitArgument {
                    relation,
                    source,
                    formal,
                    ..
                } => {
                    relation.retained_artifacts(census);
                    census.procedure(source.procedure());
                    census.procedure(formal.procedure());
                }
                CallBinding::NormalReturn {
                    relation,
                    formal,
                    result,
                }
                | CallBinding::ExceptionalReturn {
                    relation,
                    formal,
                    result,
                } => {
                    relation.retained_artifacts(census);
                    census.procedure(formal.procedure());
                    census.procedure(result.procedure());
                }
                CallBinding::ArgumentGroup(group) => {
                    group.closure_relation.retained_artifacts(census);
                    for mapping in group.mappings() {
                        for relation in mapping.provenance() {
                            relation.retained_artifacts(census);
                        }
                        census.procedure(mapping.value().actual().value().procedure());
                        census.procedure(mapping.value().formal().procedure());
                    }
                }
            }
        }
    }

    pub fn call(&self) -> &CallSiteHandle {
        &self.call
    }

    pub fn callee(&self) -> &ProcedureHandle {
        self.candidate.target()
    }

    pub fn candidate(&self) -> &DispatchCandidate {
        &self.candidate
    }

    pub fn bindings(&self) -> &[CallBinding] {
        &self.bindings
    }

    /// Attach the known cause of an open binding set.
    #[doc(hidden)]
    pub fn with_open_reasons(mut self, reasons: Vec<CallBindingPortIncomplete>) -> Self {
        self.open_reasons = reasons;
        self
    }

    #[doc(hidden)]
    pub fn with_incomplete_actuals(mut self, actuals: Vec<ValueId>) -> Self {
        self.incomplete_actuals = actuals;
        self
    }

    #[doc(hidden)]
    pub fn with_incomplete_formals(mut self, formals: Option<Vec<ProcedurePortHandle>>) -> Self {
        self.incomplete_formals = formals;
        self.port_index.1 = std::sync::OnceLock::new();
        self
    }

    fn port_index(&self) -> &PortIndex {
        self.port_index.0.get_or_init(|| {
            let mut index = PortIndex::default();
            for (i, binding) in self.bindings.iter().enumerate() {
                match binding {
                    CallBinding::Receiver { actual, formal, .. } => {
                        index
                            .actual
                            .entry(actual.clone())
                            .or_default()
                            .push(MappingIndex::Binding(i));
                        index
                            .formal
                            .entry(formal.clone())
                            .or_default()
                            .push(MappingIndex::Binding(i));
                    }
                    CallBinding::ImplicitArgument { source, formal, .. } => {
                        index
                            .actual
                            .entry(source.clone())
                            .or_default()
                            .push(MappingIndex::Binding(i));
                        index
                            .formal
                            .entry(formal.clone())
                            .or_default()
                            .push(MappingIndex::Binding(i));
                    }
                    CallBinding::ArgumentGroup(group) => {
                        for (j, mapping) in group.mappings().iter().enumerate() {
                            let entry = MappingIndex::Argument(i, j);
                            index
                                .actual
                                .entry(mapping.value().actual().value().clone())
                                .or_default()
                                .push(entry);
                            index
                                .formal
                                .entry(mapping.value().formal().clone())
                                .or_default()
                                .push(entry);
                        }
                    }
                    CallBinding::NormalReturn { formal, result, .. }
                    | CallBinding::ExceptionalReturn { formal, result, .. } => {
                        index
                            .result
                            .entry(result.clone())
                            .or_default()
                            .push(MappingIndex::Binding(i));
                        index
                            .returns
                            .entry(formal.clone())
                            .or_default()
                            .push(MappingIndex::Binding(i));
                    }
                }
            }
            index
        })
    }

    /// Look up one direction of a call boundary without treating a missing
    /// mapping on an open set as a proof of no flow.
    pub fn port_step(&self, port: CallBindingPort<'_>) -> CallBindingPortStep<'_> {
        let index = self.port_index();
        let entries = match port {
            CallBindingPort::Actual(value) => index.actual.get(value),
            CallBindingPort::Formal(value) => index.formal.get(value),
            CallBindingPort::Result(value) => index.result.get(value),
            CallBindingPort::Return(value) => index.returns.get(value),
        };
        let mappings = entries
            .into_iter()
            .flatten()
            .map(|entry| match *entry {
                MappingIndex::Binding(i) => CallBindingPortMapping::Binding(&self.bindings[i]),
                MappingIndex::Argument(i, j) => {
                    let CallBinding::ArgumentGroup(group) = &self.bindings[i] else {
                        unreachable!("argument index names a group")
                    };
                    CallBindingPortMapping::Argument(&group.mappings()[j])
                }
            })
            .collect();
        CallBindingPortStep {
            mappings,
            incomplete: self.port_incomplete(port),
        }
    }

    /// Report the disposition without allocating mappings that the caller will discard.
    pub fn port_incomplete(&self, port: CallBindingPort<'_>) -> Option<CallBindingPortIncomplete> {
        let explicit = match port {
            CallBindingPort::Result(value) => self.open_result.and_then(|(id, reason)| {
                (value.procedure() == self.call.procedure() && value.id() == id).then_some(reason)
            }),
            CallBindingPort::Return(value)
                if value.procedure() == self.callee()
                    && matches!(
                        value.kind(),
                        ProcedurePortKind::NormalReturn
                            | ProcedurePortKind::IndexedNormalReturn { .. }
                    ) =>
            {
                self.open_result.map(|(_, reason)| reason)
            }
            _ => None,
        };
        let affected = self.coverage != CandidateCoverage::Exhaustive
            && (self.coverage == CandidateCoverage::Truncated
                || matches!(port, CallBindingPort::Actual(value) if value.procedure() == self.call.procedure() && self.incomplete_actuals.contains(&value.id()))
                || match &self.incomplete_formals {
                    // An unlocalized opening affects every direction, including
                    // results, exceptional results, and return ports.
                    None => true,
                    Some(formals) => match port {
                        CallBindingPort::Formal(formal) => self
                            .port_index
                            .1
                            .get_or_init(|| formals.iter().cloned().collect())
                            .contains(formal),
                        CallBindingPort::Actual(_)
                        | CallBindingPort::Result(_)
                        | CallBindingPort::Return(_) => false,
                    },
                });
        // Resume delivery is discharged by composition, so it must not hide
        // an opening of the binding itself.
        let explicit = explicit.filter(|reason| {
            !(affected && *reason == CallBindingPortIncomplete::AwaitResumeDelivery)
        });
        let incomplete = if explicit.is_some() {
            explicit
        } else if affected {
            match self.coverage {
                CandidateCoverage::Exhaustive => None,
                CandidateCoverage::Open => Some(
                    self.open_reasons
                        .iter()
                        .copied()
                        .find(|reason| *reason != CallBindingPortIncomplete::OpenBinding)
                        .unwrap_or(CallBindingPortIncomplete::OpenBinding),
                ),
                CandidateCoverage::Truncated => Some(CallBindingPortIncomplete::TruncatedBinding),
            }
        } else {
            None
        };
        let reasons = if explicit.is_some() {
            explicit.into_iter().collect::<Vec<_>>()
        } else if affected {
            let mut reasons = self.open_reasons.clone();
            if self.coverage == CandidateCoverage::Truncated
                && !reasons.contains(&CallBindingPortIncomplete::TruncatedBinding)
            {
                reasons.push(CallBindingPortIncomplete::TruncatedBinding);
            }
            if reasons.is_empty() {
                reasons.push(CallBindingPortIncomplete::OpenBinding);
            }
            reasons
        } else {
            Vec::new()
        };
        for reason in reasons {
            use CallBindingPortIncomplete::*;
            let label = match (port, reason) {
                (CallBindingPort::Actual(_), LoneResultOfMultiResultCallee) => {
                    "actual.lone_multi_result"
                }
                (CallBindingPort::Actual(_), OpenBinding) => "actual.other",
                (CallBindingPort::Actual(_), UnboundRequiredFormal) => "actual.unbound_formal",
                (CallBindingPort::Actual(_), UnprovenEvidence) => "actual.unproven_evidence",
                (CallBindingPort::Actual(_), TruncatedBinding) => "actual.truncated",
                (CallBindingPort::Actual(_), AwaitResumeDelivery) => "actual.await_resume",
                (CallBindingPort::Actual(_), UnmodeledAwait) => "actual.unmodeled_await",
                (CallBindingPort::Formal(_), LoneResultOfMultiResultCallee) => {
                    "formal.lone_multi_result"
                }
                (CallBindingPort::Formal(_), OpenBinding) => "formal.other",
                (CallBindingPort::Formal(_), UnboundRequiredFormal) => "formal.unbound_formal",
                (CallBindingPort::Formal(_), UnprovenEvidence) => "formal.unproven_evidence",
                (CallBindingPort::Formal(_), TruncatedBinding) => "formal.truncated",
                (CallBindingPort::Formal(_), AwaitResumeDelivery) => "formal.await_resume",
                (CallBindingPort::Formal(_), UnmodeledAwait) => "formal.unmodeled_await",
                (CallBindingPort::Result(_), LoneResultOfMultiResultCallee) => {
                    "result.lone_multi_result"
                }
                (CallBindingPort::Result(_), OpenBinding) => "result.other",
                (CallBindingPort::Result(_), UnboundRequiredFormal) => "result.unbound_formal",
                (CallBindingPort::Result(_), UnprovenEvidence) => "result.unproven_evidence",
                (CallBindingPort::Result(_), TruncatedBinding) => "result.truncated",
                (CallBindingPort::Result(_), AwaitResumeDelivery) => "result.await_resume",
                (CallBindingPort::Result(_), UnmodeledAwait) => "result.unmodeled_await",
                (CallBindingPort::Return(_), LoneResultOfMultiResultCallee) => {
                    "return.lone_multi_result"
                }
                (CallBindingPort::Return(_), OpenBinding) => "return.other",
                (CallBindingPort::Return(_), UnboundRequiredFormal) => "return.unbound_formal",
                (CallBindingPort::Return(_), UnprovenEvidence) => "return.unproven_evidence",
                (CallBindingPort::Return(_), TruncatedBinding) => "return.truncated",
                (CallBindingPort::Return(_), AwaitResumeDelivery) => "return.await_resume",
                (CallBindingPort::Return(_), UnmodeledAwait) => "return.unmodeled_await",
            };
            brokk_bifrost_core::profiling::profile_count_labeled(
                "semantic.call_binding.port_incomplete",
                label,
                1,
            );
        }
        incomplete
    }

    pub fn context(&self) -> &OracleCallContext {
        &self.context
    }

    pub const fn coverage(&self) -> CandidateCoverage {
        self.coverage
    }
}
