//! Taint plan contract values: source, sink, sanitizer, transform, and store
//! bindings, the propagation-semantics identity, batch compatibility keys, and
//! plan errors. The analysis plan itself, its construction, and batching stay
//! in `brokk-bifrost-flow`.

use std::{error::Error, fmt};

use super::edge_function::TaintEdgeFunction;
use super::model::{SourceEventKey, TaintClassSet, TaintUniverseHash};
use crate::dataflow::call_model::UnmodeledCallBehavior;
use crate::value_flow::model::{
    ValueFlowCarrierId, ValueFlowCarrierKey, ValueFlowObservationPhase, ValueFlowSinkId,
    ValueFlowSourceId,
};
use brokk_bifrost_analysis::analyzer::semantic::{
    LengthDelimitedDigest, ProgramPointHandle, SemanticLocator, StableDigest,
};

/// The value-flow plan facts that the stable identity of a taint binding
/// reads: the durable key of each bound carrier and the canonical digest of a
/// program point.
pub trait TaintStableBindingContext {
    fn stable_carrier_key(&self, carrier: ValueFlowCarrierId) -> Option<&ValueFlowCarrierKey>;

    fn stable_program_point_digest(&self, point: &ProgramPointHandle) -> StableDigest;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSourceBinding {
    source: ValueFlowSourceId,
    classes: TaintClassSet,
    origin: SourceEventKey,
}

impl TaintSourceBinding {
    pub const fn new(
        source: ValueFlowSourceId,
        classes: TaintClassSet,
        origin: SourceEventKey,
    ) -> Self {
        Self {
            source,
            classes,
            origin,
        }
    }

    pub const fn source(&self) -> ValueFlowSourceId {
        self.source
    }

    pub const fn classes(&self) -> &TaintClassSet {
        &self.classes
    }

    pub const fn origin(&self) -> &SourceEventKey {
        &self.origin
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSinkBinding {
    sink: ValueFlowSinkId,
    accepted: TaintClassSet,
}

impl TaintSinkBinding {
    pub const fn new(sink: ValueFlowSinkId, accepted: TaintClassSet) -> Self {
        Self { sink, accepted }
    }

    pub const fn sink(&self) -> ValueFlowSinkId {
        self.sink
    }

    pub const fn accepted(&self) -> &TaintClassSet {
        &self.accepted
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintSanitizerBinding {
    point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    event_index: u32,
    /// The carrier whose taint is established by the sanitizer input port.
    /// For a call-bound sanitizer, the effect is applied while this carrier is
    /// mapped across the call boundary. The caller-side carrier remains
    /// available on the call-to-return edge, so an unused sanitizer result does
    /// not clear the original value.
    carrier: ValueFlowCarrierId,
    /// The carrier established by the sanitizer output port. This is retained
    /// as part of the binding identity and validated against the same value
    /// flow plan. It identifies the output path for the call-bound effect.
    output: ValueFlowCarrierId,
    removed: TaintClassSet,
    proven: bool,
    complete: bool,
}

impl TaintSanitizerBinding {
    pub const fn resolved(
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        event_index: u32,
        carrier: ValueFlowCarrierId,
        removed: TaintClassSet,
    ) -> Self {
        Self::resolved_with_output(point, phase, event_index, carrier, carrier, removed)
    }

    pub const fn resolved_with_output(
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        event_index: u32,
        carrier: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        removed: TaintClassSet,
    ) -> Self {
        Self {
            point,
            phase,
            event_index,
            carrier,
            output,
            removed,
            proven: true,
            complete: true,
        }
    }

    pub const fn unresolved(
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        event_index: u32,
        carrier: ValueFlowCarrierId,
        removed: TaintClassSet,
    ) -> Self {
        Self::unresolved_with_output(point, phase, event_index, carrier, carrier, removed)
    }

    pub const fn unresolved_with_output(
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        event_index: u32,
        carrier: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        removed: TaintClassSet,
    ) -> Self {
        Self {
            point,
            phase,
            event_index,
            carrier,
            output,
            removed,
            proven: false,
            complete: false,
        }
    }

    pub const fn proven_incomplete_with_output(
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        event_index: u32,
        carrier: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        removed: TaintClassSet,
    ) -> Self {
        Self {
            point,
            phase,
            event_index,
            carrier,
            output,
            removed,
            proven: true,
            complete: false,
        }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn phase(&self) -> ValueFlowObservationPhase {
        self.phase
    }

    pub const fn carrier(&self) -> ValueFlowCarrierId {
        self.carrier
    }

    pub const fn output(&self) -> ValueFlowCarrierId {
        self.output
    }

    pub const fn event_index(&self) -> u32 {
        self.event_index
    }

    pub const fn removed(&self) -> &TaintClassSet {
        &self.removed
    }

    pub const fn is_resolved(&self) -> bool {
        self.complete
    }

    pub const fn is_proven(&self) -> bool {
        self.proven
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintTransformBinding {
    point: ProgramPointHandle,
    phase: ValueFlowObservationPhase,
    event_index: u32,
    carrier: ValueFlowCarrierId,
    function: TaintEdgeFunction,
}

impl TaintTransformBinding {
    pub const fn new(
        point: ProgramPointHandle,
        phase: ValueFlowObservationPhase,
        event_index: u32,
        carrier: ValueFlowCarrierId,
        function: TaintEdgeFunction,
    ) -> Self {
        Self {
            point,
            phase,
            event_index,
            carrier,
            function,
        }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn phase(&self) -> ValueFlowObservationPhase {
        self.phase
    }

    pub const fn carrier(&self) -> ValueFlowCarrierId {
        self.carrier
    }

    pub const fn event_index(&self) -> u32 {
        self.event_index
    }

    pub const fn function(&self) -> &TaintEdgeFunction {
        &self.function
    }
}

/// Label transfer attached to one policy-local input-to-output flow rule.
///
/// Unlike [`TaintTransformBinding`], this is not a point-phase carrier
/// function. It fires only when the solver traverses the exact local relation,
/// which makes pass-through conditional on the input carrier being active.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintLocalTransformBinding {
    point: ProgramPointHandle,
    input: ValueFlowCarrierId,
    output: ValueFlowCarrierId,
    function: TaintEdgeFunction,
}

impl TaintLocalTransformBinding {
    pub const fn new(
        point: ProgramPointHandle,
        input: ValueFlowCarrierId,
        output: ValueFlowCarrierId,
        function: TaintEdgeFunction,
    ) -> Self {
        Self {
            point,
            input,
            output,
            function,
        }
    }

    pub const fn point(&self) -> &ProgramPointHandle {
        &self.point
    }

    pub const fn input(&self) -> ValueFlowCarrierId {
        self.input
    }

    pub const fn output(&self) -> ValueFlowCarrierId {
        self.output
    }

    pub const fn function(&self) -> &TaintEdgeFunction {
        &self.function
    }
}

// Stable binding content is shared by exact batch comparison and policy-ID
// hashing. Exhaustive destructures force new fields into that decision.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct StableSanitizerInput<'a> {
    point: StableDigest,
    phase: ValueFlowObservationPhase,
    event_index: u32,
    carrier: &'a ValueFlowCarrierKey,
    output: &'a ValueFlowCarrierKey,
    removed: &'a TaintClassSet,
    proven: bool,
    complete: bool,
}

impl TaintSanitizerBinding {
    #[doc(hidden)]
    pub fn stable_input<'a>(
        &'a self,
        plan: &'a impl TaintStableBindingContext,
    ) -> StableSanitizerInput<'a> {
        let Self {
            point,
            phase,
            event_index,
            carrier,
            output,
            removed,
            proven,
            complete,
        } = self;
        StableSanitizerInput {
            point: plan.stable_program_point_digest(point),
            phase: *phase,
            event_index: *event_index,
            carrier: plan
                .stable_carrier_key(*carrier)
                .expect("bound carrier remains in the value-flow plan"),
            output: plan
                .stable_carrier_key(*output)
                .expect("bound carrier remains in the value-flow plan"),
            removed,
            proven: *proven,
            complete: *complete,
        }
    }

    /// Write the same canonical binding content used by batch compatibility.
    #[doc(hidden)]
    pub fn push_stable_identity(
        &self,
        plan: &impl TaintStableBindingContext,
        digest: &mut LengthDelimitedDigest,
    ) {
        self.stable_input(plan).push_stable_identity(digest);
    }
}

impl StableSanitizerInput<'_> {
    fn push_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        let Self {
            point,
            phase,
            event_index,
            carrier,
            output,
            removed,
            proven,
            complete,
        } = self;
        digest.push(point.as_bytes());
        digest.push(match phase {
            ValueFlowObservationPhase::BeforeEffects => b"before_effects",
            ValueFlowObservationPhase::AfterEffects => b"after_effects",
        });
        digest.push(&event_index.to_le_bytes());
        carrier.push_stable_identity(digest);
        output.push_stable_identity(digest);
        removed.push_stable_identity(digest);
        digest.push(&[u8::from(*proven), u8::from(*complete)]);
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct StableTransformInput<'a> {
    point: StableDigest,
    phase: ValueFlowObservationPhase,
    event_index: u32,
    carrier: &'a ValueFlowCarrierKey,
    function: &'a TaintEdgeFunction,
}

impl TaintTransformBinding {
    #[doc(hidden)]
    pub fn stable_input<'a>(
        &'a self,
        plan: &'a impl TaintStableBindingContext,
    ) -> StableTransformInput<'a> {
        let Self {
            point,
            phase,
            event_index,
            carrier,
            function,
        } = self;
        StableTransformInput {
            point: plan.stable_program_point_digest(point),
            phase: *phase,
            event_index: *event_index,
            carrier: plan
                .stable_carrier_key(*carrier)
                .expect("bound carrier remains in the value-flow plan"),
            function,
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub struct StableLocalTransformInput<'a> {
    point: StableDigest,
    input: &'a ValueFlowCarrierKey,
    output: &'a ValueFlowCarrierKey,
    function: &'a TaintEdgeFunction,
}

impl TaintLocalTransformBinding {
    #[doc(hidden)]
    pub fn stable_input<'a>(
        &'a self,
        plan: &'a impl TaintStableBindingContext,
    ) -> StableLocalTransformInput<'a> {
        let Self {
            point,
            input,
            output,
            function,
        } = self;
        StableLocalTransformInput {
            point: plan.stable_program_point_digest(point),
            input: plan
                .stable_carrier_key(*input)
                .expect("bound carrier remains in the value-flow plan"),
            output: plan
                .stable_carrier_key(*output)
                .expect("bound carrier remains in the value-flow plan"),
            function,
        }
    }

    /// Write the same canonical binding content used by batch compatibility.
    #[doc(hidden)]
    pub fn push_stable_identity(
        &self,
        plan: &impl TaintStableBindingContext,
        digest: &mut LengthDelimitedDigest,
    ) {
        self.stable_input(plan).push_stable_identity(digest);
    }
}

impl StableLocalTransformInput<'_> {
    fn push_stable_identity(&self, digest: &mut LengthDelimitedDigest) {
        let Self {
            point,
            input,
            output,
            function,
        } = self;
        digest.push(point.as_bytes());
        input.push_stable_identity(digest);
        output.push_stable_identity(digest);
        function.push_stable_identity(digest);
    }
}

/// The resolution of one optional store discrimination dimension (the key a
/// value is stored under, or the store instance it is stored in).
///
/// A dimension separates two ends of a persistence boundary only when both
/// ends carry proven identities and their sets are disjoint. Everything else
/// joins: an undeclared dimension expresses "the whole store" and an unproven
/// one must not manufacture a separation the analysis cannot defend. Joining
/// is the sound direction for a may-analysis.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TaintStoreDimension {
    /// The policy did not declare this dimension on the entry.
    Undeclared,
    /// Declared, but the compiler could not prove a stable identity for the
    /// selected call's dimension port.
    Unproven,
    /// Declared and resolved to a stable identity digest minted by the
    /// policy compiler (a constant key token, or a store-instance location).
    Proven(StableDigest),
    /// Declared and resolved to a finite, non-singleton set of stable
    /// identities. The set is canonicalized by [`Self::proven_set`].
    ProvenSet(ProvenStoreIdentities),
}

/// Canonical nonempty set of stable store identities.
///
/// The field is private so callers cannot bypass the sorting and
/// deduplication invariant required by [`TaintStoreDimension::separates`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProvenStoreIdentities(Box<[StableDigest]>);

impl ProvenStoreIdentities {
    pub fn digests(&self) -> &[StableDigest] {
        &self.0
    }
}

impl TaintStoreDimension {
    /// Build a proven finite identity set.
    ///
    /// The input must contain at least one digest. Values are sorted and
    /// deduplicated so equivalent sets have identical equality, ordering, and
    /// hash identities. A singleton uses the existing [`Self::Proven`]
    /// representation so existing callers and persisted identities retain
    /// their representation.
    pub fn proven_set(digests: impl IntoIterator<Item = StableDigest>) -> Self {
        let mut digests: Vec<_> = digests.into_iter().collect();
        assert!(
            !digests.is_empty(),
            "a proven store dimension requires at least one identity"
        );
        digests.sort_unstable();
        digests.dedup();
        if let [digest] = digests.as_slice() {
            Self::Proven(*digest)
        } else {
            Self::ProvenSet(ProvenStoreIdentities(digests.into_boxed_slice()))
        }
    }

    fn separates(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Proven(left), Self::Proven(right)) => left != right,
            (Self::Proven(left), Self::ProvenSet(ProvenStoreIdentities(digests)))
            | (Self::ProvenSet(ProvenStoreIdentities(digests)), Self::Proven(left)) => {
                digests.binary_search(left).is_err()
            }
            (
                Self::ProvenSet(ProvenStoreIdentities(left)),
                Self::ProvenSet(ProvenStoreIdentities(right)),
            ) => left
                .iter()
                .all(|digest| right.binary_search(digest).is_err()),
            _ => false,
        }
    }
}

/// The runtime store identity one write or read binding participates in: the
/// declared store name plus the resolved discrimination dimensions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintStoreChannel {
    store: Box<str>,
    instance: TaintStoreDimension,
    key: TaintStoreDimension,
}

impl TaintStoreChannel {
    pub fn new(
        store: impl Into<Box<str>>,
        instance: TaintStoreDimension,
        key: TaintStoreDimension,
    ) -> Self {
        let store = store.into();
        assert!(
            !store.is_empty(),
            "a store channel requires a declared store name"
        );
        Self {
            store,
            instance,
            key,
        }
    }

    pub fn store(&self) -> &str {
        &self.store
    }

    pub const fn instance(&self) -> &TaintStoreDimension {
        &self.instance
    }

    pub const fn key(&self) -> &TaintStoreDimension {
        &self.key
    }

    /// Whether a write on this channel may reach a read on `other`.
    ///
    /// Store names must match exactly; each discrimination dimension then
    /// separates the pair only when both ends prove distinct identities.
    pub fn may_alias(&self, other: &Self) -> bool {
        self.store == other.store
            && !self.instance.separates(&other.instance)
            && !self.key.separates(&other.key)
    }
}

/// One declared store write: the internal value-flow sink observing the
/// written carrier, and the channel identity the write publishes into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintStoreWriteBinding {
    sink: ValueFlowSinkId,
    channel: TaintStoreChannel,
    complete: bool,
}

impl TaintStoreWriteBinding {
    pub const fn new(sink: ValueFlowSinkId, channel: TaintStoreChannel, complete: bool) -> Self {
        Self {
            sink,
            channel,
            complete,
        }
    }

    pub const fn sink(&self) -> ValueFlowSinkId {
        self.sink
    }

    pub const fn channel(&self) -> &TaintStoreChannel {
        &self.channel
    }

    pub const fn is_complete(&self) -> bool {
        self.complete
    }
}

/// One declared store read: the internal value-flow source establishing the
/// returned carrier, and the channel identity the read consumes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintStoreReadBinding {
    source: ValueFlowSourceId,
    channel: TaintStoreChannel,
    complete: bool,
}

impl TaintStoreReadBinding {
    pub const fn new(
        source: ValueFlowSourceId,
        channel: TaintStoreChannel,
        complete: bool,
    ) -> Self {
        Self {
            source,
            channel,
            complete,
        }
    }

    pub const fn source(&self) -> ValueFlowSourceId {
        self.source
    }

    pub const fn channel(&self) -> &TaintStoreChannel {
        &self.channel
    }

    pub const fn is_complete(&self) -> bool {
        self.complete
    }
}

const TAINT_PROPAGATION_SEMANTICS_DOMAIN: &[u8] = b"bifrost.taint.propagation-semantics.v2";

/// The identity of every ingredient that decides propagation results for one
/// solve: the workspace snapshot the plan was built from, the analysis root,
/// the value flow's own propagation semantics, the sanitizers that remove
/// taint along the way, and the persistence-store bindings that seed taint
/// across region boundaries.
///
/// This is a domain-separated SHA-256 over stable encodings, never a rendered
/// string. `Debug` output is not a stability contract, and a Debug-formatted
/// locator inside a batching identity silently splits or merges compatibility
/// classes whenever a derive or a field changes. Length-delimiting each
/// ingredient also removes the delimiter ambiguity that string concatenation
/// carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintPropagationSemanticsId(StableDigest);

impl TaintPropagationSemanticsId {
    /// Mint the identity from the ingredients themselves. There is no
    /// constructor that takes a pre-rendered string, so no caller can put a
    /// Debug rendering into this identity.
    pub fn new(
        workspace_snapshot: &StableDigest,
        root: &SemanticLocator,
        value_flow_propagation: &StableDigest,
        auxiliary_semantics: &StableDigest,
        store_semantics: &StableDigest,
    ) -> Self {
        let mut digest = LengthDelimitedDigest::new(TAINT_PROPAGATION_SEMANTICS_DOMAIN);
        digest.push(workspace_snapshot.as_bytes());
        root.push_stable_identity(&mut digest);
        digest.push(value_flow_propagation.as_bytes());
        digest.push(auxiliary_semantics.as_bytes());
        digest.push(store_semantics.as_bytes());
        Self(digest.finish())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }
}

impl fmt::Display for TaintPropagationSemanticsId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

/// Two policies may share one propagation solve exactly when every ingredient
/// that can change propagation results is equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TaintBatchCompatibilityKey {
    propagation_semantics: TaintPropagationSemanticsId,
    unmodeled_call_behavior: UnmodeledCallBehavior,
    universe: TaintUniverseHash,
}

impl TaintBatchCompatibilityKey {
    pub fn new(
        propagation_semantics: TaintPropagationSemanticsId,
        universe: TaintUniverseHash,
    ) -> Self {
        Self::with_call_behavior(
            propagation_semantics,
            UnmodeledCallBehavior::default(),
            universe,
        )
    }

    pub const fn with_call_behavior(
        propagation_semantics: TaintPropagationSemanticsId,
        unmodeled_call_behavior: UnmodeledCallBehavior,
        universe: TaintUniverseHash,
    ) -> Self {
        Self {
            propagation_semantics,
            unmodeled_call_behavior,
            universe,
        }
    }

    pub const fn propagation_semantics(&self) -> TaintPropagationSemanticsId {
        self.propagation_semantics
    }

    pub const fn unmodeled_call_behavior(&self) -> UnmodeledCallBehavior {
        self.unmodeled_call_behavior
    }

    pub const fn universe(&self) -> TaintUniverseHash {
        self.universe
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaintPlanError {
    InvalidSource,
    InvalidSink,
    InvalidCarrierBinding,
    DuplicateBinding,
    InvalidPolicy,
    DuplicatePolicyId,
    EmptyBatch,
    IncompatibleBatchMember,
    AmbiguousTransferOrder,
    InvalidLocalTransform,
    DuplicateLocalTransform,
    WriteGapLimit,
}

impl fmt::Display for TaintPlanError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSource => formatter.write_str("invalid taint source binding"),
            Self::InvalidSink => formatter.write_str("invalid taint sink binding"),
            Self::InvalidCarrierBinding => formatter.write_str("invalid taint carrier binding"),
            Self::DuplicateBinding => formatter.write_str("duplicate taint source or sink binding"),
            Self::InvalidPolicy => formatter.write_str("invalid taint policy plan"),
            Self::DuplicatePolicyId => formatter.write_str("duplicate taint policy ID"),
            Self::EmptyBatch => formatter.write_str("taint batch has no policy plans"),
            Self::IncompatibleBatchMember => {
                formatter.write_str("taint batch members have different propagation semantics")
            }
            Self::AmbiguousTransferOrder => formatter.write_str(
                "taint transfers sharing one point, phase, carrier, and ordinal are ambiguous",
            ),
            Self::InvalidLocalTransform => formatter
                .write_str("taint local transform does not name an injected value-flow relation"),
            Self::DuplicateLocalTransform => {
                formatter.write_str("duplicate taint local transform relation")
            }
            Self::WriteGapLimit => formatter.write_str("taint write-gap observer limit exceeded"),
        }
    }
}

impl Error for TaintPlanError {}
