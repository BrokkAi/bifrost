//! Value-flow carrier, source, sink, and durable-key contracts.

pub use crate::dataflow::semantic_locator_heap_bytes;
use std::{borrow::Cow, error::Error, fmt, mem::size_of_val, sync::Arc};

use brokk_bifrost_analysis::analyzer::semantic::LengthDelimitedDigest;
use brokk_bifrost_analysis::analyzer::semantic::{
    AbstractLocation, AccessPath, AccessPathRoot, AccessPathTail, AccessSelector, CallSiteHandle,
    CallSiteId, ControlEdgeKind, DurableIdentityError, DurableObjectIdentity, DurablePortIdentity,
    DurableProcedureKey, DurableValueIdentity, EvidenceCompleteness, IndexSelector,
    ProcedureHandle, ProcedurePortHandle, ProgramPointHandle, ProgramPointId, ProofStatus,
    ScopedSemanticLocator, SemanticArtifact, SemanticLocator, StableDigest, ValueFlowEndpoint,
    ValueHandle,
};
use brokk_bifrost_core::analyzer::dense_id::define_dense_id;

/// One call site named across materializations: its procedure's durable key
/// and the procedure-local call site id.
pub type DurableCallSiteKey = (DurableProcedureKey, CallSiteId);

define_dense_id! {
    /// Run-local identity for one canonical value-flow carrier.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ValueFlowCarrierId {
        new: pub,
        get: pub,
        index: pub,
        try_from_index: pub,
    }
}

define_dense_id! {
    /// Plan-local insertion identity for one resolved flow source.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ValueFlowSourceId {
        new: pub,
        get: pub,
        index: pub,
        try_from_index: pub,
    }
}

define_dense_id! {
    /// Plan-local identity for one shared source-ID set.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ValueFlowSourceListId {
        new: pub,
        get: pub,
        index: pub,
        try_from_index: pub,
    }
}

/// Source-ID sets owned once by a plan. The hash index stores only IDs;
/// collisions are resolved by comparing the complete list content.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValueFlowSourceLists {
    lists: Vec<Box<[ValueFlowSourceId]>>,
    index: brokk_bifrost_core::hash::HashMap<u64, Vec<ValueFlowSourceListId>>,
}

impl ValueFlowSourceLists {
    pub fn intern(&mut self, mut sources: Vec<ValueFlowSourceId>) -> ValueFlowSourceListId {
        use std::hash::BuildHasher;
        sources.sort_unstable();
        sources.dedup();
        let hash = self.index.hasher().hash_one(&sources);
        let candidates = self.index.entry(hash).or_default();
        if let Some(id) = candidates
            .iter()
            .find(|id| self.lists[id.index()].as_ref() == sources.as_slice())
        {
            return *id;
        }
        let id = ValueFlowSourceListId::try_from_index(self.lists.len())
            .expect("source list ID fits u32");
        self.lists.push(sources.into_boxed_slice());
        candidates.push(id);
        id
    }

    pub fn get(&self, id: ValueFlowSourceListId) -> &[ValueFlowSourceId] {
        &self.lists[id.index()]
    }

    #[doc(hidden)]
    pub fn get_checked(&self, id: ValueFlowSourceListId) -> Option<&[ValueFlowSourceId]> {
        self.lists.get(id.index()).map(Box::as_ref)
    }

    pub fn into_lists(self) -> Box<[Box<[ValueFlowSourceId]>]> {
        self.lists.into_boxed_slice()
    }
}

/// Mutable root-local source table. IDs follow insertion order and are used
/// directly by guard builders and the solver.
#[derive(Debug, Clone, Default)]
pub struct ValueFlowSources {
    pub specs: Vec<ValueFlowSourceSpec>,
    pub lists: ValueFlowSourceLists,
}

impl From<Vec<ValueFlowSourceSpec>> for ValueFlowSources {
    fn from(specs: Vec<ValueFlowSourceSpec>) -> Self {
        Self {
            specs,
            lists: ValueFlowSourceLists::default(),
        }
    }
}

impl ValueFlowSources {
    pub fn from_parts(specs: Vec<ValueFlowSourceSpec>, lists: ValueFlowSourceLists) -> Self {
        Self { specs, lists }
    }

    pub fn len(&self) -> usize {
        self.specs.len()
    }
    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }
    pub fn push(&mut self, spec: ValueFlowSourceSpec) -> ValueFlowSourceId {
        let id = ValueFlowSourceId::try_from_index(self.specs.len()).expect("source ID fits u32");
        self.specs.push(spec);
        id
    }
    pub fn ids(&self) -> impl Iterator<Item = ValueFlowSourceId> {
        (0..self.specs.len())
            .map(|index| ValueFlowSourceId::try_from_index(index).expect("source ID fits u32"))
    }
    pub fn intern_list(&mut self, ids: Vec<ValueFlowSourceId>) -> ValueFlowSourceListId {
        self.lists.intern(ids)
    }
    pub fn id_for_key(&self, key: &ValueFlowEventKey) -> Option<ValueFlowSourceId> {
        self.specs
            .iter()
            .position(|source| source.key() == key)
            .map(|index| ValueFlowSourceId::try_from_index(index).expect("source ID fits u32"))
    }
}

define_dense_id! {
    /// Run-local identity for one resolved flow sink.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ValueFlowSinkId {
        new: pub,
        get: pub,
        index: pub,
        try_from_index: pub,
    }
}

/// One live structured entity that may carry a value through the flow client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ValueFlowCarrier {
    Value(ValueHandle),
    Port(ProcedurePortHandle),
    Location(Box<AbstractLocation>),
}

impl ValueFlowCarrier {
    /// The carrier for one value. This is the only way to build a carrier
    /// from a value handle.
    ///
    /// A formal binding has one carrier, its port. Entry seeds, parameter
    /// sources and most relations name a formal parameter or receiver by its
    /// port. Some relations and call operands name it by its value instead:
    /// the `LanguageDefined` flow from a `println!` inline capture, the source
    /// of a closure capture, or a `format!` inline capture that the Rust
    /// lowering passes to the call as a direct argument. A separate `Value`
    /// carrier for the formal would give it two identities, and a fact seeded
    /// on the port would never reach what reads the value. The rule is the one
    /// `ValueFlowEndpoint::for_value` applies; every other value is its own
    /// carrier.
    pub fn for_value(value: ValueHandle) -> Self {
        match ValueFlowEndpoint::for_value(value) {
            ValueFlowEndpoint::Value(value) => Self::Value(value),
            ValueFlowEndpoint::Port(port) => Self::Port(port),
            ValueFlowEndpoint::Location(_) => {
                unreachable!("for_value names a value or a formal port")
            }
        }
    }

    pub fn procedure(&self) -> Option<&ProcedureHandle> {
        match self {
            Self::Value(value) => Some(value.procedure()),
            Self::Port(port) => Some(port.procedure()),
            Self::Location(location) => location.path().root().scoped_procedure(),
        }
    }

    pub fn for_each_retained_artifact(&self, mut visit: impl FnMut(&Arc<SemanticArtifact>)) {
        match self {
            Self::Value(value) => visit(value.procedure().artifact()),
            Self::Port(port) => visit(port.procedure().artifact()),
            Self::Location(location) => location.for_each_retained_artifact(visit),
        }
    }

    /// Census this carrier's owned provenance beneath its enclosing value.
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        let mut census =
            brokk_bifrost_analysis::analyzer::semantic::service::RetainedArtifactWalker::new(heap);
        self.retained_artifacts(&mut census);
        census.finish();
    }

    pub fn retained_artifacts(
        &self,
        census: &mut impl brokk_bifrost_analysis::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        match self {
            Self::Value(value) => census.procedure(value.procedure()),
            Self::Port(port) => census.procedure(port.procedure()),
            Self::Location(location) => {
                if census.owned_box(location.as_ref()) {
                    location.visit_retained_allocations(census);
                }
            }
        }
    }

    pub fn stable_key(&self) -> Result<ValueFlowCarrierKey, ValueFlowModelError> {
        match self {
            Self::Value(value) => {
                debug_assert!(
                    matches!(
                        ValueFlowEndpoint::for_value(value.clone()),
                        ValueFlowEndpoint::Value(_)
                    ),
                    "a formal's carrier is its port; build value carriers with \
                     ValueFlowCarrier::for_value: {value:?}"
                );
                value_key(value)
            }
            Self::Port(port) => port_key(port),
            Self::Location(location) => Ok(ValueFlowCarrierKey::Location {
                root: Box::new(root_key(location.path().root())?),
                selectors: location
                    .path()
                    .selectors()
                    .iter()
                    .map(selector_key)
                    .collect::<Result<Vec<_>, _>>()?
                    .into_boxed_slice(),
                exact: matches!(location.path().tail(), AccessPathTail::Exact),
            }),
        }
    }

    /// Whether two carriers name the same entity of the same artifact.
    ///
    /// Handle equality is materialization-scoped on purpose: `ProcedureHandle`
    /// and `ScopedSemanticLocator` compare their owning `Arc<SemanticArtifact>`
    /// by pointer, so a handle minted from a second materialization of one
    /// immutable artifact is unequal to the first even though both name the
    /// same value, port, or location. A caller that discovers an
    /// interprocedural closure can legitimately hold both, because the
    /// artifact cache is byte-bounded and can evict an artifact that a later
    /// call resolution then re-materializes.
    ///
    /// `SemanticArtifactKey` is the artifact's durable identity, and it pins
    /// the revision, adapter, IR version, configuration, and dependencies. Two
    /// handles that agree on that key and on every dense ID beneath it name one
    /// entity. Comparing through it answers the identity question without
    /// widening `stable_key` and without weakening handle equality anywhere
    /// else.
    pub fn denotes_same_entity(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Value(left), Self::Value(right)) => same_value(left, right),
            (Self::Port(left), Self::Port(right)) => same_port(left, right),
            // `AbstractLocation::new` is the only constructor and it requires
            // the object identity to be the path root, so the path carries the
            // identity and only the cardinality is left to compare.
            (Self::Location(left), Self::Location(right)) => {
                left.object().cardinality() == right.object().cardinality()
                    && same_path(left.path(), right.path())
            }
            _ => false,
        }
    }
}

/// The borrowed form of [`ProcedureHandle::durable_key`]. Carrier comparison
/// runs for every endpoint of every relation the plan reads, so it compares the
/// two identity components in place instead of cloning an owned key.
fn same_procedure(left: &ProcedureHandle, right: &ProcedureHandle) -> bool {
    left.id() == right.id() && left.artifact().key() == right.artifact().key()
}

fn same_value(left: &ValueHandle, right: &ValueHandle) -> bool {
    left.id() == right.id() && same_procedure(left.procedure(), right.procedure())
}

fn same_port(left: &ProcedurePortHandle, right: &ProcedurePortHandle) -> bool {
    left.kind() == right.kind() && same_procedure(left.procedure(), right.procedure())
}

fn same_call(left: &CallSiteHandle, right: &CallSiteHandle) -> bool {
    left.id() == right.id() && same_procedure(left.procedure(), right.procedure())
}

fn same_scoped_locator(left: &ScopedSemanticLocator, right: &ScopedSemanticLocator) -> bool {
    left.scope().key() == right.scope().key() && left.locator() == right.locator()
}

/// Whether two field selectors name one entity.
///
/// [`selector_key`] drops the scope of every field selector, so a carrier key
/// never separates two field selectors by artifact. This equality must agree
/// with that key for an artifact-independent locator (the Rust field-member
/// path), because the caller's own load and a callee's projected read of the
/// same member are one entity there. For any other locator the artifact scope
/// stays part of the identity.
fn same_field_selector(left: &ScopedSemanticLocator, right: &ScopedSemanticLocator) -> bool {
    if left.locator().is_artifact_independent_field() {
        left.locator() == right.locator()
    } else {
        same_scoped_locator(left, right)
    }
}

/// Compare roots using `carrier_key`'s flow-slot projection. When either side
/// is a substitution, that projection is the identity: its durable base has
/// no artifact key and can contain nested substitutions or contextual call
/// results that the flow-slot contract erases. Ordinary roots retain the
/// artifact-scoped handle checks below.
fn same_root(mut left: &AccessPathRoot, mut right: &AccessPathRoot) -> bool {
    loop {
        if matches!(left, AccessPathRoot::CallSubstitution { .. })
            || matches!(right, AccessPathRoot::CallSubstitution { .. })
        {
            fn durable_base(
                root: &AccessPathRoot,
            ) -> Result<Cow<'_, DurableObjectIdentity>, DurableIdentityError> {
                match root {
                    AccessPathRoot::CallSubstitution { base, .. } => Ok(Cow::Borrowed(base)),
                    _ => root.durable_identity().map(Cow::Owned),
                }
            }
            let (Ok(left_identity), Ok(right_identity)) = (durable_base(left), durable_base(right))
            else {
                return false;
            };
            return carrier_key(&left_identity) == carrier_key(&right_identity);
        }
        return match (left, right) {
            (AccessPathRoot::Value(left), AccessPathRoot::Value(right)) => same_value(left, right),
            (AccessPathRoot::CallResult(left), AccessPathRoot::CallResult(right)) => {
                same_call(left.call(), right.call())
                    && same_value(left.result(), right.result())
                    && same_procedure(left.callee(), right.callee())
            }
            (AccessPathRoot::ProcedurePort(left), AccessPathRoot::ProcedurePort(right))
            | (AccessPathRoot::CaptureSlot(left), AccessPathRoot::CaptureSlot(right)) => {
                same_port(left, right)
            }
            (AccessPathRoot::Allocation(left), AccessPathRoot::Allocation(right)) => {
                left.id() == right.id() && same_procedure(left.procedure(), right.procedure())
            }
            (AccessPathRoot::LexicalCell(left), AccessPathRoot::LexicalCell(right)) => {
                left.id() == right.id() && same_procedure(left.procedure(), right.procedure())
            }
            (AccessPathRoot::Static(left), AccessPathRoot::Static(right))
            | (AccessPathRoot::TypeSummary(left), AccessPathRoot::TypeSummary(right))
            | (AccessPathRoot::ModuleObject(left), AccessPathRoot::ModuleObject(right))
            | (AccessPathRoot::External(left), AccessPathRoot::External(right)) => {
                same_scoped_locator(left, right)
            }
            (AccessPathRoot::RuntimeObject(left), AccessPathRoot::RuntimeObject(right)) => {
                left == right
            }
            (
                AccessPathRoot::FieldPath {
                    base: left_base,
                    member: left_member,
                },
                AccessPathRoot::FieldPath {
                    base: right_base,
                    member: right_member,
                },
            ) => {
                if left_member != right_member {
                    return false;
                }
                left = left_base;
                right = right_base;
                continue;
            }
            _ => false,
        };
    }
}

fn same_path(left: &AccessPath, right: &AccessPath) -> bool {
    left.tail() == right.tail()
        && same_root(left.root(), right.root())
        && left.selectors().len() == right.selectors().len()
        && left
            .selectors()
            .iter()
            .zip(right.selectors())
            .all(|(left, right)| match (left, right) {
                (AccessSelector::Field(left), AccessSelector::Field(right)) => {
                    same_field_selector(left, right)
                }
                (AccessSelector::Property(left), AccessSelector::Property(right)) => left == right,
                (
                    AccessSelector::Index(IndexSelector::Exact(left)),
                    AccessSelector::Index(IndexSelector::Exact(right)),
                ) => same_value(left, right),
                (
                    AccessSelector::Index(IndexSelector::Constant(left)),
                    AccessSelector::Index(IndexSelector::Constant(right)),
                ) => left == right,
                (
                    AccessSelector::Index(IndexSelector::Any),
                    AccessSelector::Index(IndexSelector::Any),
                ) => true,
                _ => false,
            })
}

impl From<ValueFlowEndpoint> for ValueFlowCarrier {
    /// A `Value` endpoint becomes [`ValueFlowCarrier::for_value`], so a
    /// relation that names a formal by its value reads the formal's port.
    fn from(endpoint: ValueFlowEndpoint) -> Self {
        match endpoint {
            ValueFlowEndpoint::Value(value) => Self::for_value(value),
            ValueFlowEndpoint::Port(port) => Self::Port(port),
            ValueFlowEndpoint::Location(location) => Self::Location(location),
        }
    }
}

impl From<&ValueFlowEndpoint> for ValueFlowCarrier {
    fn from(endpoint: &ValueFlowEndpoint) -> Self {
        endpoint.clone().into()
    }
}

/// Stable semantic identity for a carrier, independent of run-local dense IDs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowCarrierKey {
    Value {
        locator: SemanticLocator,
        role: Box<str>,
        ordinal: Option<u32>,
    },
    Port {
        procedure: SemanticLocator,
        kind: ValueFlowPortKey,
    },
    Allocation {
        locator: SemanticLocator,
    },
    CallResult {
        call: SemanticLocator,
        result: Box<ValueFlowCarrierKey>,
        callee: SemanticLocator,
    },
    ScopedRoot {
        kind: ValueFlowScopedRootKind,
        locator: SemanticLocator,
    },
    RuntimeObject {
        runtime_profile_digest: String,
        realm: String,
        exposure_id: String,
        container_member: String,
        state_boundary: String,
        refinement_identity: StableDigest,
        active_model_set_hash: String,
        manifest_digest: String,
        shard_id: String,
        behavior_id: String,
        activation_source: String,
    },
    LexicalCell {
        locator: SemanticLocator,
        binding: DurableValueIdentity,
    },
    Location {
        root: Box<ValueFlowCarrierKey>,
        selectors: Box<[ValueFlowSelectorKey]>,
        exact: bool,
    },
}

impl ValueFlowCarrierKey {
    /// Add this carrier's checkout-independent structured identity to `digest`.
    ///
    /// The caller owns the outer domain separation. Every carrier and selector
    /// variant is tagged, collection lengths are explicit, and locators use the
    /// semantic layer's sanctioned stable encoding. The explicit work stack is
    /// intentional: access paths can be deeply nested and identity production
    /// must not consume the Rust call stack.
    pub fn push_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        self.push_stable_identity_with(digest, None);
    }

    /// Add this carrier's structured identity relative to its owning
    /// procedure. Procedure-local source movement is normalized. Procedure
    /// locators at a call boundary retain an anchor-free declaration address;
    /// other locators outside the owner remain exact external inputs.
    pub fn push_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    ) {
        self.push_stable_identity_with(digest, Some(procedure));
    }

    fn push_stable_identity_with(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: Option<&SemanticLocator>,
    ) {
        enum Part<'key> {
            Carrier(&'key ValueFlowCarrierKey),
            Selector(&'key ValueFlowSelectorKey),
        }

        let mut pending = vec![Part::Carrier(self)];
        while let Some(part) = pending.pop() {
            match part {
                Part::Carrier(Self::Value {
                    locator,
                    role,
                    ordinal,
                }) => {
                    digest.push(b"value");
                    push_value_identity(digest, locator, role.as_ref(), *ordinal, procedure);
                }
                Part::Carrier(Self::Port {
                    procedure: port_procedure,
                    kind,
                }) => {
                    digest.push(b"port");
                    push_call_boundary_procedure(digest, port_procedure, procedure);
                    match kind {
                        ValueFlowPortKey::Receiver => digest.push(b"receiver"),
                        ValueFlowPortKey::Parameter { ordinal } => {
                            digest.push(b"parameter");
                            digest.push(&ordinal.to_le_bytes());
                        }
                        ValueFlowPortKey::NormalReturn => digest.push(b"normal_return"),
                        ValueFlowPortKey::IndexedNormalReturn { ordinal } => {
                            digest.push(b"indexed_normal_return");
                            digest.push(&ordinal.to_le_bytes());
                        }
                        ValueFlowPortKey::ExceptionalReturn => digest.push(b"exceptional_return"),
                        ValueFlowPortKey::Capture { slot } => {
                            digest.push(b"capture");
                            digest.push(&slot.to_le_bytes());
                        }
                    }
                }
                Part::Carrier(Self::Allocation { locator }) => {
                    digest.push(b"allocation");
                    push_carrier_locator(digest, locator, procedure);
                }
                Part::Carrier(Self::CallResult {
                    call,
                    result,
                    callee,
                }) => {
                    digest.push(b"call_result");
                    push_carrier_locator(digest, call, procedure);
                    push_call_boundary_procedure(digest, callee, procedure);
                    pending.push(Part::Carrier(result));
                }
                Part::Carrier(Self::ScopedRoot { kind, locator }) => {
                    digest.push(b"scoped_root");
                    digest.push(match kind {
                        ValueFlowScopedRootKind::Static => b"static",
                        ValueFlowScopedRootKind::TypeSummary => b"type_summary",
                        ValueFlowScopedRootKind::ModuleObject => b"module_object",
                        ValueFlowScopedRootKind::External => b"external",
                    });
                    push_carrier_locator(digest, locator, procedure);
                }
                Part::Carrier(Self::RuntimeObject {
                    runtime_profile_digest,
                    realm,
                    exposure_id,
                    container_member,
                    state_boundary,
                    refinement_identity,
                    active_model_set_hash,
                    manifest_digest,
                    shard_id,
                    behavior_id,
                    activation_source,
                }) => {
                    digest.push(b"runtime_object");
                    digest.push(runtime_profile_digest.as_bytes());
                    digest.push(realm.as_bytes());
                    digest.push(exposure_id.as_bytes());
                    digest.push(container_member.as_bytes());
                    digest.push(state_boundary.as_bytes());
                    digest.push(refinement_identity.as_bytes());
                    digest.push(active_model_set_hash.as_bytes());
                    digest.push(manifest_digest.as_bytes());
                    digest.push(shard_id.as_bytes());
                    digest.push(behavior_id.as_bytes());
                    digest.push(activation_source.as_bytes());
                }
                Part::Carrier(Self::LexicalCell { locator, binding }) => {
                    digest.push(b"lexical_cell");
                    push_carrier_locator(digest, locator, procedure);
                    digest.push(b"binding");
                    push_value_identity(
                        digest,
                        &binding.locator,
                        binding.role.as_ref(),
                        binding.ordinal,
                        procedure,
                    );
                }
                Part::Carrier(Self::Location {
                    root,
                    selectors,
                    exact,
                }) => {
                    digest.push(b"location");
                    digest.push(if *exact { b"exact" } else { b"prefix" });
                    digest.push(
                        &u64::try_from(selectors.len())
                            .expect("value-flow selector count fits in u64")
                            .to_le_bytes(),
                    );
                    for selector in selectors.iter().rev() {
                        pending.push(Part::Selector(selector));
                    }
                    pending.push(Part::Carrier(root));
                }
                Part::Selector(ValueFlowSelectorKey::Field(locator)) => {
                    digest.push(b"field");
                    push_carrier_locator(digest, locator, procedure);
                }
                Part::Selector(ValueFlowSelectorKey::Property(property)) => {
                    digest.push(b"property");
                    digest.push(property.as_bytes());
                }
                Part::Selector(ValueFlowSelectorKey::ExactIndex(index)) => {
                    digest.push(b"exact_index");
                    pending.push(Part::Carrier(index));
                }
                Part::Selector(ValueFlowSelectorKey::ConstantIndex(index)) => {
                    digest.push(b"constant_index");
                    digest.push(&index.to_le_bytes());
                }
                Part::Selector(ValueFlowSelectorKey::AnyIndex) => digest.push(b"any_index"),
            }
        }
    }

    /// Checkout-independent fingerprint for one stable value-flow carrier.
    pub fn stable_fingerprint(&self) -> StableDigest {
        stable_fingerprint_with(b"bifrost-value-flow-carrier-key-v1", |digest| {
            self.push_stable_identity(digest)
        })
    }

    /// Conservative retained size, including boxed nested access paths.
    pub fn retained_allocations(
        &self,
        census: &mut impl brokk_bifrost_analysis::analyzer::semantic::service::ArtifactRetentionVisitor,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic::service::RetentionScratch;
        let mut pending = RetentionScratch::default();
        pending.push(self, census);
        while !census.is_refused() {
            let Some(key) = pending.pop() else {
                break;
            };
            match key {
                Self::Value { locator, role, .. } => {
                    census.locator(locator);
                    census.owned_slice(role.as_bytes());
                }
                Self::Port { procedure, .. } => census.locator(procedure),
                Self::Allocation { locator } | Self::ScopedRoot { locator, .. } => {
                    census.locator(locator)
                }
                Self::RuntimeObject {
                    runtime_profile_digest,
                    realm,
                    exposure_id,
                    container_member,
                    state_boundary,
                    active_model_set_hash,
                    manifest_digest,
                    shard_id,
                    behavior_id,
                    activation_source,
                    ..
                } => {
                    for text in [
                        runtime_profile_digest,
                        realm,
                        exposure_id,
                        container_member,
                        state_boundary,
                        active_model_set_hash,
                        manifest_digest,
                        shard_id,
                        behavior_id,
                        activation_source,
                    ] {
                        census.owned_string(text);
                    }
                }
                Self::LexicalCell { locator, binding } => {
                    census.locator(locator);
                    census.locator(&binding.locator);
                    census.owned_slice(binding.role.as_bytes());
                }
                Self::CallResult {
                    call,
                    result,
                    callee,
                } => {
                    census.locator(call);
                    census.locator(callee);
                    if census.owned_box(result.as_ref()) {
                        pending.push(result.as_ref(), census);
                    }
                }
                Self::Location {
                    root, selectors, ..
                } => {
                    if census.owned_box(root.as_ref()) {
                        pending.push(root.as_ref(), census);
                    }
                    if census.owned_slice(selectors.as_ref()) {
                        for selector in selectors {
                            match selector {
                                ValueFlowSelectorKey::Field(locator) => census.locator(locator),
                                ValueFlowSelectorKey::Property(property) => {
                                    census.owned_string(property);
                                }
                                ValueFlowSelectorKey::ExactIndex(key) => {
                                    if census.owned_box(key.as_ref()) {
                                        pending.push(key.as_ref(), census);
                                    }
                                }
                                ValueFlowSelectorKey::ConstantIndex(_)
                                | ValueFlowSelectorKey::AnyIndex => {}
                            }
                        }
                    }
                }
            }
        }
        pending.release(census);
    }

    pub fn retained_bytes(&self) -> usize {
        let mut total = std::mem::size_of::<Self>();
        let mut stack = vec![self];
        while let Some(key) = stack.pop() {
            match key {
                Self::Value { locator, role, .. } => {
                    total = total
                        .saturating_add(semantic_locator_heap_bytes(locator))
                        .saturating_add(role.len());
                }
                Self::Port { procedure, .. } => {
                    total = total.saturating_add(semantic_locator_heap_bytes(procedure));
                }
                Self::Allocation { locator } | Self::ScopedRoot { locator, .. } => {
                    total = total.saturating_add(semantic_locator_heap_bytes(locator));
                }
                Self::RuntimeObject {
                    runtime_profile_digest,
                    realm,
                    exposure_id,
                    container_member,
                    state_boundary,
                    active_model_set_hash,
                    manifest_digest,
                    shard_id,
                    behavior_id,
                    activation_source,
                    ..
                } => {
                    total = total
                        .saturating_add(runtime_profile_digest.len())
                        .saturating_add(realm.len())
                        .saturating_add(exposure_id.len())
                        .saturating_add(container_member.len())
                        .saturating_add(state_boundary.len())
                        .saturating_add(active_model_set_hash.len())
                        .saturating_add(manifest_digest.len())
                        .saturating_add(shard_id.len())
                        .saturating_add(behavior_id.len())
                        .saturating_add(activation_source.len())
                        .saturating_add(std::mem::size_of::<StableDigest>());
                }
                Self::LexicalCell { locator, binding } => {
                    total = total
                        .saturating_add(semantic_locator_heap_bytes(locator))
                        .saturating_add(semantic_locator_heap_bytes(&binding.locator))
                        .saturating_add(binding.role.len());
                }
                Self::CallResult {
                    call,
                    result,
                    callee,
                } => {
                    total = total
                        .saturating_add(semantic_locator_heap_bytes(call))
                        .saturating_add(semantic_locator_heap_bytes(callee))
                        .saturating_add(std::mem::size_of::<Self>());
                    stack.push(result);
                }
                Self::Location {
                    root, selectors, ..
                } => {
                    total = total
                        .saturating_add(std::mem::size_of::<Self>())
                        .saturating_add(size_of_val(selectors.as_ref()));
                    stack.push(root);
                    for selector in selectors {
                        match selector {
                            ValueFlowSelectorKey::Field(locator) => {
                                total = total.saturating_add(semantic_locator_heap_bytes(locator));
                            }
                            ValueFlowSelectorKey::Property(property) => {
                                total = total.saturating_add(property.len());
                            }
                            ValueFlowSelectorKey::ExactIndex(key) => {
                                total = total.saturating_add(std::mem::size_of::<Self>());
                                stack.push(key);
                            }
                            ValueFlowSelectorKey::ConstantIndex(_) => {}
                            ValueFlowSelectorKey::AnyIndex => {}
                        }
                    }
                }
            }
        }
        total
    }
}

fn push_carrier_locator(
    digest: &mut LengthDelimitedDigest,
    locator: &SemanticLocator,
    procedure: Option<&SemanticLocator>,
) {
    push_summary_identity(digest, locator, procedure);
}

pub trait SummaryIdentity {
    fn push_summary_stable_identity(&self, digest: &mut LengthDelimitedDigest);
    fn push_summary_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    );
}

impl SummaryIdentity for SemanticLocator {
    fn push_summary_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        self.push_stable_identity(digest);
    }

    fn push_summary_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    ) {
        self.push_procedure_local_identity(digest, procedure);
    }
}

impl SummaryIdentity for ValueFlowCarrierKey {
    fn push_summary_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        self.push_stable_identity(digest);
    }

    fn push_summary_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    ) {
        self.push_procedure_local_identity(digest, procedure);
    }
}

impl SummaryIdentity for ValueFlowEventKey {
    fn push_summary_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        self.push_stable_identity(digest);
    }

    fn push_summary_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    ) {
        self.push_procedure_local_identity(digest, procedure);
    }
}

pub fn push_summary_identity<T: SummaryIdentity + ?Sized>(
    digest: &mut LengthDelimitedDigest,
    value: &T,
    procedure: Option<&SemanticLocator>,
) {
    match procedure {
        Some(procedure) => value.push_summary_procedure_local_identity(digest, procedure),
        None => value.push_summary_stable_identity(digest),
    }
}

fn stable_fingerprint_with(
    domain: &[u8],
    push_identity: impl FnOnce(&mut LengthDelimitedDigest),
) -> StableDigest {
    let mut digest = LengthDelimitedDigest::new(domain);
    push_identity(&mut digest);
    digest.finish()
}

fn push_value_identity(
    digest: &mut LengthDelimitedDigest,
    locator: &SemanticLocator,
    role: &str,
    ordinal: Option<u32>,
    procedure: Option<&SemanticLocator>,
) {
    push_carrier_locator(digest, locator, procedure);
    digest.push(role.as_bytes());
    match ordinal {
        Some(ordinal) => {
            digest.push(b"ordinal");
            digest.push(&ordinal.to_le_bytes());
        }
        None => digest.push(b"no_ordinal"),
    }
}

/// Encode the procedure on the other side of a call boundary.
///
/// A procedure-local caller contract separately binds the call target's
/// semantic environment and output dependency, so its carrier identity names
/// the callee by lineage rather than absorbing that callee's source anchors.
fn push_call_boundary_procedure(
    digest: &mut LengthDelimitedDigest,
    procedure: &SemanticLocator,
    owner: Option<&SemanticLocator>,
) {
    if owner.is_some() {
        procedure.push_anchor_free_procedure_declaration_identity(digest);
    } else {
        procedure.push_stable_identity(digest);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowPortKey {
    Receiver,
    Parameter { ordinal: u32 },
    NormalReturn,
    IndexedNormalReturn { ordinal: u32 },
    ExceptionalReturn,
    Capture { slot: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowScopedRootKind {
    Static,
    TypeSummary,
    ModuleObject,
    External,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowSelectorKey {
    Field(SemanticLocator),
    Property(String),
    ExactIndex(Box<ValueFlowCarrierKey>),
    ConstantIndex(u128),
    AnyIndex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowEventKind {
    Source,
    Sink,
    Sanitizer,
    Transform,
}

/// Policy auxiliary observations have a namespace separate from ordinary sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowAuxiliarySourceRole {
    StoreRead,
    SanitizerInput,
    SanitizerOutput,
}
impl ValueFlowAuxiliarySourceRole {
    pub const fn stable_label(self) -> &'static str {
        match self {
            Self::StoreRead => "store_read",
            Self::SanitizerInput => "sanitizer_input",
            Self::SanitizerOutput => "sanitizer_output",
        }
    }
    pub fn from_stable_label(value: &str) -> Option<Self> {
        match value {
            "store_read" => Some(Self::StoreRead),
            "sanitizer_input" => Some(Self::SanitizerInput),
            "sanitizer_output" => Some(Self::SanitizerOutput),
            _ => None,
        }
    }
}

/// Stable identity for one resolved semantic event binding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ValueFlowEventKey {
    site: SemanticLocator,
    ordinal: u32,
    kind: ValueFlowEventKind,
    auxiliary_source_role: Option<ValueFlowAuxiliarySourceRole>,
}

impl std::hash::Hash for ValueFlowEventKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.site.hash(state);
        self.ordinal.hash(state);
        self.kind.hash(state);
        if let Some(role) = self.auxiliary_source_role {
            b"policy_auxiliary_source_role".hash(state);
            role.hash(state);
        }
    }
}

impl ValueFlowEventKey {
    /// Rebuild a validated event identity from a durable output product. The
    /// site is already the semantic source mapping selected at bind time.
    pub fn from_stable_site(site: SemanticLocator, ordinal: u32, kind: ValueFlowEventKind) -> Self {
        Self {
            site,
            ordinal,
            kind,
            auxiliary_source_role: None,
        }
    }

    pub fn at_point(
        point: &ProgramPointHandle,
        ordinal: u32,
        kind: ValueFlowEventKind,
    ) -> Result<Self, ValueFlowModelError> {
        let row = point
            .procedure()
            .semantics()
            .point(point.id())
            .ok_or(ValueFlowModelError::StaleProgramPoint)?;
        let site = source_locator(point.procedure(), row.source)?;
        debug_assert_eq!(
            site.declaration()
                .segments()
                .last()
                .map(|segment| segment.anchor()),
            Some(point.procedure().semantics().locator().anchor()),
            "an event source mapping retains its procedure declaration anchor"
        );
        Ok(Self {
            site,
            ordinal,
            kind,
            auxiliary_source_role: None,
        })
    }

    pub fn auxiliary_source(
        site: SemanticLocator,
        ordinal: u32,
        role: ValueFlowAuxiliarySourceRole,
    ) -> Self {
        Self {
            site,
            ordinal,
            kind: ValueFlowEventKind::Source,
            auxiliary_source_role: Some(role),
        }
    }
    pub const fn auxiliary_source_role(&self) -> Option<ValueFlowAuxiliarySourceRole> {
        self.auxiliary_source_role
    }

    pub const fn site(&self) -> &SemanticLocator {
        &self.site
    }

    pub const fn ordinal(&self) -> u32 {
        self.ordinal
    }

    pub const fn kind(&self) -> ValueFlowEventKind {
        self.kind
    }

    /// Add this event's checkout-independent structured identity to `digest`.
    pub fn push_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        self.push_stable_identity_with(digest, None);
    }

    pub fn push_procedure_local_identity(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: &SemanticLocator,
    ) {
        self.push_stable_identity_with(digest, Some(procedure));
    }

    fn push_stable_identity_with(
        &self,
        digest: &mut LengthDelimitedDigest,
        procedure: Option<&SemanticLocator>,
    ) {
        digest.push(b"value_flow_event");
        match procedure {
            Some(owner) if self.site.belongs_to_procedure(owner) => {
                self.site.push_procedure_local_identity(digest, owner);
            }
            Some(_) => {
                digest.push(b"cross-procedure-event");
                self.site.push_enclosing_declaration_local_identity(digest);
            }
            None => self.site.push_stable_identity(digest),
        }
        digest.push(&self.ordinal.to_le_bytes());
        digest.push(match self.kind {
            ValueFlowEventKind::Source => b"source",
            ValueFlowEventKind::Sink => b"sink",
            ValueFlowEventKind::Sanitizer => b"sanitizer",
            ValueFlowEventKind::Transform => b"transform",
        });
        if let Some(role) = self.auxiliary_source_role {
            digest.push(b"policy_auxiliary_source_role");
            digest.push(role.stable_label().as_bytes());
        }
    }

    /// Owned event identity payload; inline storage belongs to the caller.
    #[doc(hidden)]
    pub fn retained_heap(
        &self,
        heap: &mut brokk_bifrost_analysis::analyzer::store::cache_budget::RetainedHeap,
    ) {
        use brokk_bifrost_analysis::analyzer::semantic::service::ArtifactRetentionVisitor;
        let mut census =
            brokk_bifrost_analysis::analyzer::semantic::service::RetainedArtifactWalker::new(heap);
        census.locator(&self.site);
        census.finish();
    }

    pub fn retained_bytes(&self) -> usize {
        std::mem::size_of::<Self>().saturating_add(semantic_locator_heap_bytes(&self.site))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ValueFlowObservationPhase {
    BeforeEffects,
    AfterEffects,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueFlowSourceSpec {
    selected_entry: Option<std::sync::Arc<super::selected_entry::SelectedSourceEntryView>>,
    key: ValueFlowEventKey,
    point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    carrier: ValueFlowCarrier,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    /// Source events that must already reach this source's carrier at its
    /// observation point before this source can be activated. `None` keeps
    /// the historical unconditional source behavior.
    conditional_triggers: Option<ValueFlowSourceListId>,
    /// Exact invocations whose dispatch is required by endpoint selection.
    dispatch_obligations: Box<[CallSiteHandle]>,
}

impl ValueFlowSourceSpec {
    /// Build a proven source observed before effects at this program point.
    pub fn at_point(
        point: &ProgramPointHandle,
        ordinal: u32,
        carrier: ValueFlowCarrier,
    ) -> Result<Self, ValueFlowModelError> {
        Ok(Self::new(
            ValueFlowEventKey::at_point(point, ordinal, ValueFlowEventKind::Source)?,
            point.clone(),
            ValueFlowObservationPhase::BeforeEffects,
            carrier,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        ))
    }

    pub fn new(
        key: ValueFlowEventKey,
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        carrier: ValueFlowCarrier,
        proof: ProofStatus,
        completeness: EvidenceCompleteness,
    ) -> Self {
        Self {
            key,
            point,
            phase,
            carrier,
            proof,
            completeness,
            dispatch_obligations: Box::new([]),
            conditional_triggers: None,
            selected_entry: None,
        }
    }

    /// Retain the exact discovery-owned entry for a selected source root.
    pub fn with_selected_entry(
        mut self,
        entry: std::sync::Arc<super::selected_entry::SelectedSourceEntryView>,
    ) -> Self {
        assert!(
            entry.matches_source(&self.point, self.phase, &self.carrier),
            "a selected entry belongs to this exact source observation"
        );
        self.selected_entry = Some(entry);
        self
    }

    pub fn selected_entry(
        &self,
    ) -> Option<&std::sync::Arc<super::selected_entry::SelectedSourceEntryView>> {
        self.selected_entry.as_ref()
    }

    /// Make this source conditional on one of the supplied source events
    /// already reaching the same carrier at this observation point.
    ///
    /// The plan validates that every trigger names a source in the plan.
    /// Intern the ID set in the source table before attaching it here.
    pub fn when_sources_reach(mut self, triggers: ValueFlowSourceListId) -> Self {
        self.conditional_triggers = Some(triggers);
        self
    }

    /// Retain the exact calls that must be discharged for this endpoint's
    /// resolved-call selection. Structural and declared endpoints need none.
    pub fn requiring_dispatches(mut self, calls: Box<[CallSiteHandle]>) -> Self {
        assert!(
            calls
                .iter()
                .all(|call| call.procedure() == self.point.procedure())
        );
        self.dispatch_obligations = calls;
        self
    }

    pub fn dispatch_obligations(&self) -> &[CallSiteHandle] {
        &self.dispatch_obligations
    }

    pub fn key(&self) -> &ValueFlowEventKey {
        &self.key
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn phase(&self) -> ValueFlowObservationPhase {
        self.phase
    }

    pub fn carrier(&self) -> &ValueFlowCarrier {
        &self.carrier
    }

    pub fn proof(&self) -> &ProofStatus {
        &self.proof
    }

    pub fn completeness(&self) -> &EvidenceCompleteness {
        &self.completeness
    }

    /// Source events that activate this source, or `None` for an
    /// unconditional source.
    pub fn activation_triggers(&self) -> Option<ValueFlowSourceListId> {
        self.conditional_triggers
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValueFlowSinkSpec {
    key: ValueFlowEventKey,
    point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    carrier: ValueFlowCarrier,
    proof: ProofStatus,
    completeness: EvidenceCompleteness,
    /// Exact invocations whose dispatch is required by endpoint selection.
    dispatch_obligations: Box<[CallSiteHandle]>,
    conditional_activation: Option<ConditionalActivation>,
}

/// An activation probe: the trigger source list, and an optional ending edge.
type ConditionalActivation = (
    ValueFlowSourceListId,
    Option<(ProgramPointId, ControlEdgeKind)>,
);

impl ValueFlowSinkSpec {
    /// Build a proven sink observed after effects at this program point.
    pub fn at_point(
        point: &ProgramPointHandle,
        ordinal: u32,
        carrier: ValueFlowCarrier,
    ) -> Result<Self, ValueFlowModelError> {
        Ok(Self::new(
            ValueFlowEventKey::at_point(point, ordinal, ValueFlowEventKind::Sink)?,
            point.clone(),
            ValueFlowObservationPhase::AfterEffects,
            carrier,
            ProofStatus::Proven,
            EvidenceCompleteness::Complete,
        ))
    }

    pub fn new(
        key: ValueFlowEventKey,
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        carrier: ValueFlowCarrier,
        proof: ProofStatus,
        completeness: EvidenceCompleteness,
    ) -> Self {
        Self {
            key,
            point,
            phase,
            carrier,
            proof,
            completeness,
            dispatch_obligations: Box::new([]),
            conditional_activation: None,
        }
    }

    /// Observe the incoming conditional-source activation state, before sources
    /// in this phase are generated. These terminal observations never propagate.
    #[doc(hidden)]
    pub fn at_conditional_activation(
        mut self,
        triggers: ValueFlowSourceListId,
        ending_edge: Option<(ProgramPointId, ControlEdgeKind)>,
    ) -> Self {
        self.conditional_activation = Some((triggers, ending_edge));
        self
    }

    #[doc(hidden)]
    pub const fn conditional_activation(&self) -> Option<ConditionalActivation> {
        self.conditional_activation
    }

    /// Retain the exact calls that must be discharged for this endpoint's
    /// resolved-call selection. Structural and declared endpoints need none.
    pub fn requiring_dispatches(mut self, calls: Box<[CallSiteHandle]>) -> Self {
        assert!(
            calls
                .iter()
                .all(|call| call.procedure() == self.point.procedure())
        );
        self.dispatch_obligations = calls;
        self
    }

    pub fn dispatch_obligations(&self) -> &[CallSiteHandle] {
        &self.dispatch_obligations
    }

    pub fn key(&self) -> &ValueFlowEventKey {
        &self.key
    }

    pub fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn phase(&self) -> ValueFlowObservationPhase {
        self.phase
    }

    pub fn carrier(&self) -> &ValueFlowCarrier {
        &self.carrier
    }

    pub fn proof(&self) -> &ProofStatus {
        &self.proof
    }

    pub fn completeness(&self) -> &EvidenceCompleteness {
        &self.completeness
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueFlowModelError {
    StaleProgramPoint,
    StaleSourceMapping,
    StaleCarrier,
}

impl fmt::Display for ValueFlowModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleProgramPoint => formatter.write_str("value-flow event point is stale"),
            Self::StaleSourceMapping => {
                formatter.write_str("value-flow carrier source mapping is stale")
            }
            Self::StaleCarrier => formatter.write_str("value-flow carrier is stale"),
        }
    }
}

impl Error for ValueFlowModelError {}

fn source_locator(
    procedure: &ProcedureHandle,
    source: brokk_bifrost_analysis::analyzer::semantic::SourceMappingId,
) -> Result<SemanticLocator, ValueFlowModelError> {
    procedure
        .source_locator(source)
        .cloned()
        .ok_or(ValueFlowModelError::StaleSourceMapping)
}

impl From<DurableIdentityError> for ValueFlowModelError {
    fn from(error: DurableIdentityError) -> Self {
        match error {
            DurableIdentityError::StaleRow => Self::StaleCarrier,
            DurableIdentityError::StaleSourceMapping => Self::StaleSourceMapping,
        }
    }
}

/// Project the oracle's durable object identity onto the carrier key.
///
/// This view is lossy on purpose: a carrier is a flow slot, not a
/// context-sensitive object, so the call contexts a call-result identity
/// carries are dropped and a capture port keeps only its artifact-dense slot.
/// Lexical cells retain their bound value identity because one lowering can
/// create several cells at one source locator. The other locator-rooted
/// identities collapse into `ScopedRoot`. Nothing here reads a handle: the
/// durable identity already did that once.
fn carrier_key(identity: &DurableObjectIdentity) -> ValueFlowCarrierKey {
    match identity {
        DurableObjectIdentity::Value(value) => value_carrier_key(value),
        DurableObjectIdentity::FieldPath { base, member } => ValueFlowCarrierKey::Location {
            root: Box::new(carrier_key(base)),
            selectors: Box::new([ValueFlowSelectorKey::Field(member.clone())]),
            exact: true,
        },
        // Flow carriers denote the underlying slot and intentionally drop
        // the invocation context used by object identity.
        DurableObjectIdentity::CallSubstitution { base, .. } => carrier_key(base),
        DurableObjectIdentity::CallResult {
            call,
            result,
            callee,
            ..
        } => ValueFlowCarrierKey::CallResult {
            call: call.clone(),
            result: Box::new(value_carrier_key(result)),
            callee: callee.clone(),
        },
        DurableObjectIdentity::ProcedurePort { procedure, port }
        | DurableObjectIdentity::CaptureSlot { procedure, port } => ValueFlowCarrierKey::Port {
            procedure: procedure.clone(),
            kind: match port {
                DurablePortIdentity::Receiver => ValueFlowPortKey::Receiver,
                DurablePortIdentity::Parameter { ordinal } => {
                    ValueFlowPortKey::Parameter { ordinal: *ordinal }
                }
                DurablePortIdentity::NormalReturn => ValueFlowPortKey::NormalReturn,
                DurablePortIdentity::IndexedNormalReturn { ordinal } => {
                    ValueFlowPortKey::IndexedNormalReturn { ordinal: *ordinal }
                }
                DurablePortIdentity::ExceptionalReturn => ValueFlowPortKey::ExceptionalReturn,
                DurablePortIdentity::Capture { slot, .. } => {
                    ValueFlowPortKey::Capture { slot: *slot }
                }
            },
        },
        DurableObjectIdentity::Allocation { locator } => ValueFlowCarrierKey::Allocation {
            locator: locator.clone(),
        },
        DurableObjectIdentity::Static { locator } => ValueFlowCarrierKey::ScopedRoot {
            kind: ValueFlowScopedRootKind::Static,
            locator: locator.clone(),
        },
        DurableObjectIdentity::LexicalCell { locator, binding } => {
            ValueFlowCarrierKey::LexicalCell {
                locator: locator.clone(),
                binding: binding.clone(),
            }
        }
        DurableObjectIdentity::TypeSummary { locator } => ValueFlowCarrierKey::ScopedRoot {
            kind: ValueFlowScopedRootKind::TypeSummary,
            locator: locator.clone(),
        },
        DurableObjectIdentity::ModuleObject { locator } => ValueFlowCarrierKey::ScopedRoot {
            kind: ValueFlowScopedRootKind::ModuleObject,
            locator: locator.clone(),
        },
        DurableObjectIdentity::External { locator } => ValueFlowCarrierKey::ScopedRoot {
            kind: ValueFlowScopedRootKind::External,
            locator: locator.clone(),
        },
        DurableObjectIdentity::RuntimeObject {
            runtime_profile_digest,
            realm,
            exposure_id,
            container_member,
            state_boundary,
            refinement_identity,
            active_model_set_hash,
            manifest_digest,
            shard_id,
            behavior_id,
            activation_source,
        } => ValueFlowCarrierKey::RuntimeObject {
            runtime_profile_digest: runtime_profile_digest.clone(),
            realm: realm.clone(),
            exposure_id: exposure_id.clone(),
            container_member: container_member.clone(),
            state_boundary: state_boundary.clone(),
            refinement_identity: *refinement_identity,
            active_model_set_hash: active_model_set_hash.clone(),
            manifest_digest: manifest_digest.clone(),
            shard_id: shard_id.clone(),
            behavior_id: behavior_id.clone(),
            activation_source: activation_source.clone(),
        },
    }
}

fn value_carrier_key(value: &DurableValueIdentity) -> ValueFlowCarrierKey {
    ValueFlowCarrierKey::Value {
        locator: value.locator.clone(),
        role: value.role.clone(),
        ordinal: value.ordinal,
    }
}

fn value_key(value: &ValueHandle) -> Result<ValueFlowCarrierKey, ValueFlowModelError> {
    Ok(value_carrier_key(&DurableValueIdentity::of(value)?))
}

fn port_key(port: &ProcedurePortHandle) -> Result<ValueFlowCarrierKey, ValueFlowModelError> {
    Ok(carrier_key(&DurableObjectIdentity::ProcedurePort {
        procedure: port.procedure().semantics().locator().clone(),
        port: DurablePortIdentity::of(port)?,
    }))
}

fn root_key(root: &AccessPathRoot) -> Result<ValueFlowCarrierKey, ValueFlowModelError> {
    Ok(carrier_key(&root.durable_identity()?))
}

fn selector_key(selector: &AccessSelector) -> Result<ValueFlowSelectorKey, ValueFlowModelError> {
    match selector {
        // The scope is dropped here on purpose; `same_field_selector` is the
        // equality that agrees with this key for artifact-independent members.
        AccessSelector::Field(field) => Ok(ValueFlowSelectorKey::Field(field.locator().clone())),
        AccessSelector::Property(property) => Ok(ValueFlowSelectorKey::Property(property.clone())),
        AccessSelector::Index(IndexSelector::Exact(index)) => Ok(ValueFlowSelectorKey::ExactIndex(
            Box::new(value_key(index)?),
        )),
        AccessSelector::Index(IndexSelector::Constant(index)) => {
            Ok(ValueFlowSelectorKey::ConstantIndex(*index))
        }
        AccessSelector::Index(IndexSelector::Any) => Ok(ValueFlowSelectorKey::AnyIndex),
    }
}
