//! Immutable resolution answers and their identity translation contracts.

use super::batch_contracts::FactReferenceSiteMetadata;
use super::batch_metrics::ResolutionBatchMetrics;
use super::model::clone_completion_with_poll as clone_resolution_completion_with_poll;
use super::model::*;
use super::query_dto::ReferenceSearchAnswer;
use super::typed_lowering_dto::LoweredBindingProjection;
use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
use brokk_bifrost_core::analyzer::resolution_facts::*;
use brokk_bifrost_core::analyzer::structural::callable::{
    ApplicabilityVerdict, CallableRejectionReason, FailingArgument, InvocationPhase,
};
use brokk_bifrost_core::analyzer::structural::resolution::RejectionReason;
use brokk_bifrost_core::analyzer::type_layers::TypeLayers;

pub use brokk_bifrost_store_api::reference_vocabulary::FactReferenceReceiverGap;

/// Positive operation-local receiver channels retained for one callable target.
///
/// Open receiver evidence may add another channel, but it cannot retract a
/// compatible route that full evaluation already selected. This set therefore
/// stays separate from [`FactCallableReceiverDisposition::gap`], just as a
/// resolution answer retains best-effort targets separately from its
/// completion evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactCallableReceiverChannels {
    None,
    SelfReceiver,
    External,
    SelfAndExternal,
}

impl FactCallableReceiverChannels {
    pub const fn includes_self_receiver(self) -> bool {
        matches!(self, Self::SelfReceiver | Self::SelfAndExternal)
    }

    pub const fn includes_external(self) -> bool {
        matches!(self, Self::External | Self::SelfAndExternal)
    }

    pub const fn with_self_receiver(self) -> Self {
        self.with_channels(Self::SelfReceiver)
    }

    pub const fn with_external(self) -> Self {
        self.with_channels(Self::External)
    }

    pub const fn with_channels(self, added: Self) -> Self {
        let includes_self_receiver =
            self.includes_self_receiver() || added.includes_self_receiver();
        let includes_external = self.includes_external() || added.includes_external();
        match (includes_self_receiver, includes_external) {
            (false, false) => Self::None,
            (true, false) => Self::SelfReceiver,
            (false, true) => Self::External,
            (true, true) => Self::SelfAndExternal,
        }
    }
}

/// Receiver-channel evidence selected for one callable target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactCallableReceiverDisposition {
    channels: FactCallableReceiverChannels,
    gap: Option<FactReferenceReceiverGap>,
}

impl FactCallableReceiverDisposition {
    #[doc(hidden)]
    pub const fn from_parts(
        channels: FactCallableReceiverChannels,
        gap: Option<FactReferenceReceiverGap>,
    ) -> Self {
        assert!(
            !matches!(channels, FactCallableReceiverChannels::None) || gap.is_some(),
            "an empty receiver channel set requires explicit incomplete evidence"
        );
        assert!(
            !matches!(channels, FactCallableReceiverChannels::SelfAndExternal)
                || matches!(gap, Some(FactReferenceReceiverGap::AmbiguousReceiver)),
            "both positive receiver channels require ambiguity evidence"
        );
        assert!(
            !matches!(gap, Some(FactReferenceReceiverGap::AmbiguousReceiver))
                || matches!(channels, FactCallableReceiverChannels::SelfAndExternal),
            "receiver ambiguity requires both positive channels"
        );
        assert!(
            !matches!(gap, Some(FactReferenceReceiverGap::MissingOrigin))
                || matches!(channels, FactCallableReceiverChannels::None),
            "a missing receiver origin cannot publish a positive channel"
        );
        Self { channels, gap }
    }

    pub const fn empty() -> Self {
        Self {
            channels: FactCallableReceiverChannels::None,
            gap: None,
        }
    }

    pub const fn self_receiver() -> Self {
        Self::from_parts(FactCallableReceiverChannels::SelfReceiver, None)
    }

    pub const fn external() -> Self {
        Self::from_parts(FactCallableReceiverChannels::External, None)
    }

    pub const fn unresolved(gap: FactReferenceReceiverGap) -> Self {
        Self::from_parts(FactCallableReceiverChannels::None, Some(gap))
    }

    pub const fn channels(self) -> FactCallableReceiverChannels {
        self.channels
    }

    pub const fn gap(self) -> Option<FactReferenceReceiverGap> {
        self.gap
    }

    pub fn observe_self_receiver(&mut self) {
        self.channels = self.channels.with_self_receiver();
        self.refresh_ambiguity();
    }

    pub fn observe_external(&mut self) {
        self.channels = self.channels.with_external();
        self.refresh_ambiguity();
    }

    pub fn mark_unresolved(&mut self) {
        self.refresh_ambiguity();
        if self.channels != FactCallableReceiverChannels::SelfAndExternal && self.gap.is_none() {
            self.gap = Some(FactReferenceReceiverGap::UnresolvedReceiver);
        }
    }

    pub fn refresh_ambiguity(&mut self) {
        if self.channels == FactCallableReceiverChannels::SelfAndExternal {
            self.gap = Some(FactReferenceReceiverGap::AmbiguousReceiver);
        }
    }
}

/// Receiver disposition for one canonical target of a callable answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactCallableReceiverTargetDisposition {
    pub target: SemanticId,
    pub disposition: FactCallableReceiverDisposition,
}

/// The selected operation's callable-applicability decision for one source
/// declaration considered at its root call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactCallableCandidateApplicability {
    target: SemanticId,
    verdict: ApplicabilityVerdict,
    reason: Option<CallableRejectionReason>,
    phase: Option<InvocationPhase>,
    fixed_array_invocation:
        Option<brokk_bifrost_semantic::analyzer::semantic::call_binding::FixedArrayInvocation>,
    failing_argument: Option<FailingArgument>,
    traced_route: bool,
}

impl FactCallableCandidateApplicability {
    pub fn with_target(mut self, target: SemanticId) -> Self {
        self.target = target;
        self
    }
    /// Classify `target` against the answer that brought it to this call's
    /// applicability check. Applicability filters drop the witnesses of the
    /// candidates they refuse, so whether the candidate arrived through a
    /// traced native lookup that covered its own rejected routes is read here,
    /// while its witness still exists.
    pub fn assessed(
        target: SemanticId,
        verdict: ApplicabilityVerdict,
        reason: Option<CallableRejectionReason>,
        witnesses: &[ResolutionWitness],
    ) -> Self {
        Self {
            target,
            verdict,
            reason,
            phase: None,
            fixed_array_invocation: None,
            failing_argument: None,
            traced_route: witnesses.iter().any(|witness| {
                witness.target() == target
                    && witness
                        .native_provenance()
                        .is_some_and(|provenance| provenance.rejection_coverage)
            }),
        }
    }

    pub const fn in_phase(mut self, phase: Option<InvocationPhase>) -> Self {
        self.phase = phase;
        self
    }

    pub const fn with_failing_argument(mut self, argument: Option<FailingArgument>) -> Self {
        assert!(
            argument.is_none() || matches!(self.verdict, ApplicabilityVerdict::Inapplicable),
            "only an inapplicable candidate has a failing argument"
        );
        self.failing_argument = argument;
        self
    }

    pub const fn target(self) -> SemanticId {
        self.target
    }

    pub const fn verdict(self) -> ApplicabilityVerdict {
        self.verdict
    }

    pub const fn reason(self) -> Option<CallableRejectionReason> {
        self.reason
    }

    /// The assessor certified the selected repeated parameter as an array.
    pub const fn fixed_array_invocation(
        self,
    ) -> Option<brokk_bifrost_semantic::analyzer::semantic::call_binding::FixedArrayInvocation>
    {
        self.fixed_array_invocation
    }

    pub fn with_fixed_array_invocation(
        mut self,
        fixed: Option<
            brokk_bifrost_semantic::analyzer::semantic::call_binding::FixedArrayInvocation,
        >,
    ) -> Self {
        self.fixed_array_invocation = fixed;
        self
    }

    /// The invocation phase whose test decided this candidate verdict.
    pub const fn phase(self) -> Option<InvocationPhase> {
        self.phase
    }

    pub const fn failing_argument(self) -> Option<FailingArgument> {
        self.failing_argument
    }

    /// Whether the candidate's own lookup witness was a traced native route
    /// with rejection coverage when the applicability check received it.
    pub const fn traced_route(self) -> bool {
        self.traced_route
    }
}

impl FactCallableReceiverTargetDisposition {
    #[doc(hidden)]
    pub const fn new(target: SemanticId, disposition: FactCallableReceiverDisposition) -> Self {
        Self {
            target,
            disposition,
        }
    }

    pub const fn target(self) -> SemanticId {
        self.target
    }

    pub const fn disposition(self) -> FactCallableReceiverDisposition {
        self.disposition
    }
}

/// Where one member candidate was found.
///
/// `owner` is the type the member lookup matched the target on, `receiver` is
/// the qualifier's own type the walk started from, and `hierarchy_depth`
/// counts the hops from `receiver` to `owner`: zero, with the two equal, when
/// the qualifier's own type declares it. A target with no row here is
/// unattributed, which is not the same as depth zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactMemberOwner {
    target: SemanticId,
    owner: SemanticId,
    receiver: SemanticId,
    kind: ResolutionMemberKind,
    pub route_kind: FactMemberRouteKind,
    hierarchy_depth: u32,
    owner_path: Box<[SemanticId]>,
    implementation_hop: bool,
    pub go_interface_owner: Option<bool>,
    /// Bitset of (pointer receiver, pointer operand, addressable) runtime cases
    /// that selected this direct member. Zero has no preparation proof.
    pub go_receiver_preparation_cases: u8,
    /// Query-local selected Rust receiver search depth. `Some(0)` means the
    /// member was found before a user Deref step; absence makes no claim.
    pub rust_receiver_deref_steps: Option<u8>,
    pub rust_receiver_reference_depth: Option<u8>,
    /// Query-local Python fact: this route proves which class-dictionary entry
    /// the name selects, and the member binding is open only for these reasons,
    /// all about the entry's value (an unproven nested-class creation, or a value
    /// that may be a descriptor). A definition-only reply discharges them; the
    /// value keeps them. The name describes the first case.
    pub unproven_class_creation: Option<ResolutionCompletion>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum FactMemberRouteKind {
    Member,
    KotlinCandidate,
    Extension,
    TypeQualified,
}

impl FactMemberOwner {
    pub fn with_implementation_hop(mut self, implementation_hop: bool) -> Self {
        assert!(!implementation_hop || self.hierarchy_depth > 0);
        self.implementation_hop = implementation_hop;
        self
    }

    pub fn proven_route(
        target: SemanticId,
        kind: ResolutionMemberKind,
        owner_path: Box<[SemanticId]>,
    ) -> Self {
        let receiver = *owner_path
            .first()
            .expect("member route starts at its receiver");
        let owner = *owner_path.last().expect("member route ends at its owner");
        let hierarchy_depth = u32::try_from(owner_path.len() - 1).expect("member depth fits u32");
        Self {
            target,
            owner,
            receiver,
            kind,
            route_kind: FactMemberRouteKind::Member,
            hierarchy_depth,
            owner_path,
            implementation_hop: false,
            go_interface_owner: None,
            go_receiver_preparation_cases: 0,
            rust_receiver_deref_steps: None,
            rust_receiver_reference_depth: None,
            unproven_class_creation: None,
        }
    }

    pub fn with_unproven_class_creation(self, reasons: ResolutionCompletion) -> Self {
        Self {
            unproven_class_creation: Some(reasons),
            ..self
        }
    }

    /// The reasons that are all of this route's openness when only the value is
    /// unknown (see the field).
    pub fn unproven_class_creation(&self) -> Option<&ResolutionCompletion> {
        self.unproven_class_creation.as_ref()
    }

    pub const fn target(&self) -> SemanticId {
        self.target
    }

    pub const fn owner(&self) -> SemanticId {
        self.owner
    }

    pub const fn receiver(&self) -> SemanticId {
        self.receiver
    }

    /// The member kind the lookup matched, which a consumer needs to read the
    /// target's own member rows back.
    pub const fn kind(&self) -> ResolutionMemberKind {
        self.kind
    }

    #[doc(hidden)]
    pub const fn route_kind(&self) -> FactMemberRouteKind {
        self.route_kind
    }

    pub const fn hierarchy_depth(&self) -> u32 {
        self.hierarchy_depth
    }

    pub fn owner_path(&self) -> &[SemanticId] {
        &self.owner_path
    }

    #[doc(hidden)]
    pub const fn go_interface_owner(&self) -> Option<bool> {
        self.go_interface_owner
    }

    #[doc(hidden)]
    pub const fn go_receiver_preparation_cases(&self) -> u8 {
        self.go_receiver_preparation_cases
    }

    pub const fn rust_receiver_deref_steps(&self) -> Option<u8> {
        match self.rust_receiver_deref_steps {
            Some(u8::MAX) => None,
            depth => depth,
        }
    }

    pub const fn rust_receiver_reference_depth(&self) -> Option<u8> {
        match self.rust_receiver_reference_depth {
            Some(u8::MAX) => None,
            depth => depth,
        }
    }

    pub const fn implementation_hop(&self) -> bool {
        self.implementation_hop
    }
}

/// The owner types a member lookup searched completely without finding the
/// member. Boxed in the answer: it is rare, and `FactResolutionAnswer` is the
/// large variant of the scheduler's outcome enum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactAbsentMember {
    pub owners: Box<[SemanticId]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactMemberRejection {
    pub owner: FactMemberOwner,
    pub reason: RejectionReason,
}

impl FactMemberRejection {
    pub const fn owner(&self) -> &FactMemberOwner {
        &self.owner
    }

    pub const fn reason(&self) -> RejectionReason {
        self.reason
    }
}

/// Binding plus the typed projection states produced for one source reference.
#[derive(Clone, PartialEq, Eq)]
pub struct FactResolutionAnswer {
    pub query_obligations: super::QueryObligations,
    pub site_metadata: Option<FactReferenceSiteMetadata>,
    pub callable_receiver_dispositions: Box<[FactCallableReceiverTargetDisposition]>,
    pub callable_candidate_applicability: Box<[FactCallableCandidateApplicability]>,
    pub call_target_boundary: ResolutionCompletion,
    // Invocation evidence contributes to aggregate completion, never binding identity.
    pub application_completion: Option<ResolutionCompletion>,
    // #7619: proof obligations belong to this reply, including saved scheduler replies.
    pub external_argument_reasons: Box<[SemanticId]>,
    pub external_call_binding_reasons: Box<[SemanticId]>,
    pub external_constructor_hierarchy_reasons: Box<[SemanticId]>,
    pub member_owners: Box<[FactMemberOwner]>,
    pub member_rejections: Box<[FactMemberRejection]>,
    pub model_member_selection: Option<Box<super::FactModelMemberSelection>>,
    pub absent_member: Option<Box<FactAbsentMember>>,
    #[doc(hidden)]
    pub type_bound_receiver: bool,
    pub external_unindexed_receiver: bool,
    /// Whether an unbound member reference's receiver has no type candidate at
    /// all: every route's qualifier slot was evaluated and stayed empty.
    pub untyped_receiver: bool,
    pub observed_type_identity: Option<SemanticId>,
    pub binding: ResolutionAnswer,
    pub root_projections: Box<[LoweredBindingProjection]>,
    pub projected_frontiers: Box<[TypedFrontierState]>,
    pub projected_type_shapes: Option<Box<FactProjectedTypeShapeSet>>,
    pub completion: ResolutionCompletion,
}

impl std::fmt::Debug for FactResolutionAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FactResolutionAnswer")
            .field("query_obligations", &self.query_obligations)
            .field("site_metadata", &self.site_metadata)
            .field(
                "callable_receiver_dispositions",
                &self.callable_receiver_dispositions,
            )
            .field(
                "callable_candidate_applicability",
                &self.callable_candidate_applicability,
            )
            .field("call_target_boundary", &self.call_target_boundary)
            .field("application_completion", &self.application_completion)
            .field("external_argument_reasons", &self.external_argument_reasons)
            .field(
                "external_call_binding_reasons",
                &self.external_call_binding_reasons,
            )
            .field(
                "external_constructor_hierarchy_reasons",
                &self.external_constructor_hierarchy_reasons,
            )
            .field("member_owners", &self.member_owners)
            .field("member_rejections", &self.member_rejections)
            .field("model_member_selection", &self.model_member_selection)
            .field("absent_member", &self.absent_member)
            .field("type_bound_receiver", &self.type_bound_receiver)
            .field("observed_type_identity", &self.observed_type_identity)
            .field("binding", &self.binding)
            .field("root_projections", &self.root_projections)
            .field("projected_frontiers", &self.projected_frontiers)
            .field("projected_type_shapes", &self.projected_type_shapes)
            .field("completion", &self.completion)
            .finish()
    }
}

// Ordered sets for argument discharge, receiver-call propagation, and the
// separately guarded constructor-owner hierarchy exception.
pub type ExternalArgumentReasonSets = (Box<[SemanticId]>, Box<[SemanticId]>, Box<[SemanticId]>);

/// One query-local structural type expression after positional generic
/// substitution. The nodes are keyed by typed slot identity so the expression
/// stays flat and stack-safe even for nested applications.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FactProjectedTypeShape {
    pub output_slot: SemanticId,
    pub root_slot: SemanticId,
    pub nodes: Box<[FactProjectedTypeNode]>,
    pub completion: ResolutionCompletion,
    pub supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactProjectedTypeShapeSet {
    pub shapes: Box<[FactProjectedTypeShape]>,
}

impl FactProjectedTypeShape {
    #[doc(hidden)]
    pub const fn output_slot(&self) -> SemanticId {
        self.output_slot
    }

    #[doc(hidden)]
    pub const fn root_slot(&self) -> SemanticId {
        self.root_slot
    }

    #[doc(hidden)]
    pub fn nodes(&self) -> &[FactProjectedTypeNode] {
        &self.nodes
    }

    #[doc(hidden)]
    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    #[doc(hidden)]
    pub const fn supported(&self) -> bool {
        self.supported
    }
}

/// Fold a selected type shape once, evaluating children before their parent.
/// Missing nodes and cycles refuse the result; spelling belongs to the caller.
#[doc(hidden)]
pub fn fold_projected_type_shape_with<T>(
    shape: &FactProjectedTypeShape,
    mut render: impl FnMut(
        &FactProjectedTypeNode,
        &std::collections::HashMap<SemanticId, T>,
    ) -> Option<T>,
) -> Option<T> {
    let nodes = shape
        .nodes()
        .iter()
        .map(|node| (node.slot(), node))
        .collect::<std::collections::HashMap<SemanticId, _>>();
    let mut rendered = std::collections::HashMap::<SemanticId, T>::new();
    let mut active = std::collections::HashSet::new();
    let mut pending = vec![(shape.root_slot(), false)];
    while let Some((slot, finish)) = pending.pop() {
        let node = nodes.get(&slot)?;
        if !finish {
            if rendered.contains_key(&slot) {
                continue;
            }
            if !active.insert(slot) {
                return None;
            }
            pending.push((slot, true));
            match node.form() {
                FactProjectedTypeNodeForm::Alias(child)
                | FactProjectedTypeNodeForm::Slice(child)
                | FactProjectedTypeNodeForm::Array(child) => pending.push((*child, false)),
                FactProjectedTypeNodeForm::Map { key, value } => {
                    pending.push((*value, false));
                    pending.push((*key, false));
                }
                FactProjectedTypeNodeForm::Applied(arguments) => {
                    pending.extend(arguments.iter().rev().map(|argument| (*argument, false)));
                }
                FactProjectedTypeNodeForm::Leaf
                | FactProjectedTypeNodeForm::Channel { .. }
                | FactProjectedTypeNodeForm::Unsupported => {}
            }
            continue;
        }

        let spelling = render(node, &rendered)?;
        rendered.insert(slot, spelling);
        active.remove(&slot);
    }
    rendered.remove(&shape.root_slot())
}

#[derive(Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct FactProjectedTypeNode {
    pub slot: SemanticId,
    pub identity: SemanticId,
    pub layers: TypeLayers,
    pub form: FactProjectedTypeNodeForm,
}

impl std::fmt::Debug for FactProjectedTypeNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("FactProjectedTypeNode");
        s.field("slot", &self.slot)
            .field("identity", &self.identity)
            .field("indirection", &self.indirection());
        if self.layers.mutable_references() != 0 {
            s.field("layers", &self.layers);
        }
        s.field("form", &self.form).finish()
    }
}

impl FactProjectedTypeNode {
    #[doc(hidden)]
    pub const fn slot(&self) -> SemanticId {
        self.slot
    }

    #[doc(hidden)]
    pub const fn identity(&self) -> SemanticId {
        self.identity
    }

    #[doc(hidden)]
    pub const fn indirection(&self) -> u32 {
        self.layers.indirection()
    }

    #[doc(hidden)]
    pub const fn form(&self) -> &FactProjectedTypeNodeForm {
        &self.form
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum FactProjectedTypeNodeForm {
    Alias(SemanticId),
    Leaf,
    Slice(SemanticId),
    Channel {
        direction: CanonicalChannelDirection,
        element: SemanticId,
    },
    Array(SemanticId),
    Map {
        key: SemanticId,
        value: SemanticId,
    },
    Applied(Box<[SemanticId]>),
    Unsupported,
}

// Identity lever: bump this domain whenever the canonical node layout changes.
// Directional channel nodes extend the canonical layout.
pub const STRUCTURAL_TYPE_IDENTITY_DOMAIN: &[u8] = b"bifrost-structural-type-identity:v3";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalChannelDirection {
    Both,
    Send,
    Receive,
}

impl CanonicalChannelDirection {
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Both => b"both",
            Self::Send => b"send",
            Self::Receive => b"receive",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CanonicalTypeIdentity {
    Nominal { digest: [u8; 32], indirection: u32 },
    Structural { digest: [u8; 32], indirection: u32 },
}

#[derive(Debug, Clone, Copy)]
pub enum CanonicalTypeNode {
    Nominal {
        digest: [u8; 32],
        indirection: u32,
    },
    Sequence {
        element: SemanticId,
        indirection: u32,
    },
    Channel {
        direction: CanonicalChannelDirection,
        element: SemanticId,
        indirection: u32,
    },
    Map {
        key: SemanticId,
        value: SemanticId,
        indirection: u32,
    },
    Alias {
        target: SemanticId,
        indirection: u32,
    },
}

/// Canonicalize selected type evidence with bounded, iterative postorder.
/// The reader must refuse gaps, ambiguous frontiers and untrusted leaves.
pub fn canonical_type_identity(
    root: SemanticId,
    read: impl FnMut(SemanticId) -> Option<CanonicalTypeNode>,
) -> Option<CanonicalTypeIdentity> {
    canonical_type_identity_with_poll(root, read, || true)
}

/// The poll is charged once for each popped traversal entry, including exits.
pub fn canonical_type_identity_with_poll(
    root: SemanticId,
    mut read: impl FnMut(SemanticId) -> Option<CanonicalTypeNode>,
    mut poll: impl FnMut() -> bool,
) -> Option<CanonicalTypeIdentity> {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    const MAX_VISITS: usize = 512;
    let mut pending = vec![(root, false)];
    let mut active = brokk_bifrost_core::hash::HashSet::default();
    let mut complete = brokk_bifrost_core::hash::HashMap::default();
    let mut visits = 0;
    while let Some((slot, exiting)) = pending.pop() {
        if !poll() {
            return None;
        }
        visits += 1;
        if visits > MAX_VISITS {
            return None;
        }
        if complete.contains_key(&slot) {
            continue;
        }
        let node = read(slot)?;
        if !exiting {
            if !active.insert(slot) {
                return None;
            }
            pending.push((slot, true));
            match node {
                CanonicalTypeNode::Nominal { .. } => {}
                CanonicalTypeNode::Sequence { element, .. }
                | CanonicalTypeNode::Channel { element, .. } => pending.push((element, false)),
                CanonicalTypeNode::Map { key, value, .. } => {
                    pending.push((value, false));
                    pending.push((key, false));
                }
                CanonicalTypeNode::Alias { target, .. } => pending.push((target, false)),
            }
            continue;
        }
        active.remove(&slot);
        let identity = match node {
            CanonicalTypeNode::Nominal {
                digest,
                indirection,
            } => CanonicalTypeIdentity::Nominal {
                digest,
                indirection,
            },
            CanonicalTypeNode::Alias {
                target,
                indirection,
            } => {
                let child = *complete.get(&target)?;
                match child {
                    CanonicalTypeIdentity::Nominal {
                        digest,
                        indirection: depth,
                    } => CanonicalTypeIdentity::Nominal {
                        digest,
                        indirection: depth.checked_add(indirection)?,
                    },
                    CanonicalTypeIdentity::Structural {
                        digest,
                        indirection: depth,
                    } => CanonicalTypeIdentity::Structural {
                        digest,
                        indirection: depth.checked_add(indirection)?,
                    },
                }
            }
            CanonicalTypeNode::Sequence {
                element,
                indirection,
            } => {
                let mut hash = CanonicalHasher::new(STRUCTURAL_TYPE_IDENTITY_DOMAIN);
                hash.field("constructor", b"sequence");
                hash.field("element", &child_digest(*complete.get(&element)?));
                CanonicalTypeIdentity::Structural {
                    digest: hash.finish(),
                    indirection,
                }
            }
            CanonicalTypeNode::Channel {
                direction,
                element,
                indirection,
            } => {
                let mut hash = CanonicalHasher::new(STRUCTURAL_TYPE_IDENTITY_DOMAIN);
                hash.field("constructor", b"channel");
                hash.field("direction", direction.bytes());
                hash.field("element", &child_digest(*complete.get(&element)?));
                CanonicalTypeIdentity::Structural {
                    digest: hash.finish(),
                    indirection,
                }
            }
            CanonicalTypeNode::Map {
                key,
                value,
                indirection,
            } => {
                let mut hash = CanonicalHasher::new(STRUCTURAL_TYPE_IDENTITY_DOMAIN);
                hash.field("constructor", b"map");
                hash.field("key", &child_digest(*complete.get(&key)?));
                hash.field("value", &child_digest(*complete.get(&value)?));
                CanonicalTypeIdentity::Structural {
                    digest: hash.finish(),
                    indirection,
                }
            }
        };
        complete.insert(slot, identity);
    }
    complete.remove(&root)
}

fn child_digest(identity: CanonicalTypeIdentity) -> [u8; 32] {
    use brokk_bifrost_core::analyzer::canonical_hash::CanonicalHasher;
    match identity {
        CanonicalTypeIdentity::Nominal {
            digest,
            indirection,
        } => {
            let mut hash = CanonicalHasher::new(STRUCTURAL_TYPE_IDENTITY_DOMAIN);
            hash.field("constructor", b"nominal-leaf");
            hash.field("indirection", &indirection.to_be_bytes());
            hash.field("digest", &digest);
            hash.finish()
        }
        CanonicalTypeIdentity::Structural {
            digest,
            indirection,
        } => {
            let mut hash = CanonicalHasher::new(STRUCTURAL_TYPE_IDENTITY_DOMAIN);
            hash.field("constructor", b"structural-child");
            hash.field("indirection", &indirection.to_be_bytes());
            hash.field("digest", &digest);
            hash.finish()
        }
    }
}

#[cfg(test)]
mod channel_identity_tests {
    use super::{
        CanonicalChannelDirection, CanonicalTypeNode, SemanticId, canonical_type_identity,
        canonical_type_identity_with_poll,
    };

    #[test]
    pub fn directional_channels_distinguish_element_and_pointer_depth() {
        let root = SemanticId::for_test(b"channel-root");
        let element = SemanticId::for_test(b"channel-element");
        let typed = |direction, element_digest, element_indirection, root_indirection| {
            canonical_type_identity(root, |slot| {
                if slot == root {
                    Some(CanonicalTypeNode::Channel {
                        direction,
                        element,
                        indirection: root_indirection,
                    })
                } else if slot == element {
                    Some(CanonicalTypeNode::Nominal {
                        digest: [element_digest; 32],
                        indirection: element_indirection,
                    })
                } else {
                    None
                }
            })
            .unwrap()
        };
        let both = typed(CanonicalChannelDirection::Both, 1, 0, 0);
        let send = typed(CanonicalChannelDirection::Send, 1, 0, 0);
        let receive = typed(CanonicalChannelDirection::Receive, 1, 0, 0);
        assert_ne!(both, send);
        assert_ne!(both, receive);
        assert_ne!(send, receive);
        assert_ne!(receive, typed(CanonicalChannelDirection::Receive, 2, 0, 0));
        assert_ne!(receive, typed(CanonicalChannelDirection::Receive, 1, 1, 0));
        assert_ne!(receive, typed(CanonicalChannelDirection::Receive, 1, 0, 1));
        assert!(canonical_type_identity_with_poll(root, |_| None, || true).is_none());
        assert!(canonical_type_identity_with_poll(root, |_| None, || false).is_none());
    }

    #[test]
    pub fn nested_direction_and_alias_are_structural_but_defined_type_is_nominal() {
        let outer = SemanticId::for_test(b"outer-channel");
        let inner = SemanticId::for_test(b"inner-channel");
        let leaf = SemanticId::for_test(b"channel-leaf");
        let alias = SemanticId::for_test(b"channel-alias");
        let nested = |inner_direction| {
            canonical_type_identity(outer, |slot| {
                if slot == outer {
                    Some(CanonicalTypeNode::Channel {
                        direction: CanonicalChannelDirection::Send,
                        element: inner,
                        indirection: 0,
                    })
                } else if slot == inner {
                    Some(CanonicalTypeNode::Channel {
                        direction: inner_direction,
                        element: leaf,
                        indirection: 0,
                    })
                } else if slot == leaf {
                    Some(CanonicalTypeNode::Nominal {
                        digest: [1; 32],
                        indirection: 1,
                    })
                } else {
                    None
                }
            })
            .unwrap()
        };
        assert_ne!(
            nested(CanonicalChannelDirection::Receive),
            nested(CanonicalChannelDirection::Both)
        );
        let literal = nested(CanonicalChannelDirection::Receive);
        let alias_identity = canonical_type_identity(alias, |slot| {
            if slot == alias {
                Some(CanonicalTypeNode::Alias {
                    target: outer,
                    indirection: 0,
                })
            } else if slot == outer {
                Some(CanonicalTypeNode::Channel {
                    direction: CanonicalChannelDirection::Send,
                    element: inner,
                    indirection: 0,
                })
            } else if slot == inner {
                Some(CanonicalTypeNode::Channel {
                    direction: CanonicalChannelDirection::Receive,
                    element: leaf,
                    indirection: 0,
                })
            } else if slot == leaf {
                Some(CanonicalTypeNode::Nominal {
                    digest: [1; 32],
                    indirection: 1,
                })
            } else {
                None
            }
        });
        assert_eq!(alias_identity, Some(literal));
        assert_ne!(
            canonical_type_identity(outer, |_| Some(CanonicalTypeNode::Nominal {
                digest: [3; 32],
                indirection: 0,
            })),
            Some(literal)
        );
    }
}

pub fn canonical_projected_type_identity(
    shape: &FactProjectedTypeShape,
    leaf: impl FnMut(SemanticId) -> Option<[u8; 32]>,
) -> Option<CanonicalTypeIdentity> {
    canonical_projected_type_identity_with_poll(shape, leaf, || true)
}

pub fn canonical_projected_type_identity_with_poll(
    shape: &FactProjectedTypeShape,
    mut leaf: impl FnMut(SemanticId) -> Option<[u8; 32]>,
    poll: impl FnMut() -> bool,
) -> Option<CanonicalTypeIdentity> {
    if !shape.supported() || shape.completion() != &ResolutionCompletion::Complete {
        return None;
    }
    let nodes = shape
        .nodes()
        .iter()
        .map(|node| (node.slot(), node))
        .collect::<brokk_bifrost_core::hash::HashMap<_, _>>();
    canonical_type_identity_with_poll(
        shape.root_slot(),
        |slot| {
            let node = nodes.get(&slot)?;
            let indirection = node.indirection();
            Some(match node.form() {
                FactProjectedTypeNodeForm::Leaf => CanonicalTypeNode::Nominal {
                    digest: leaf(node.identity())?,
                    indirection,
                },
                FactProjectedTypeNodeForm::Slice(element) => CanonicalTypeNode::Sequence {
                    element: *element,
                    indirection,
                },
                FactProjectedTypeNodeForm::Channel { direction, element } => {
                    CanonicalTypeNode::Channel {
                        direction: *direction,
                        element: *element,
                        indirection,
                    }
                }
                FactProjectedTypeNodeForm::Map { key, value } => CanonicalTypeNode::Map {
                    key: *key,
                    value: *value,
                    indirection,
                },
                FactProjectedTypeNodeForm::Alias(target) => CanonicalTypeNode::Alias {
                    target: *target,
                    indirection,
                },
                FactProjectedTypeNodeForm::Array(_)
                | FactProjectedTypeNodeForm::Applied(_)
                | FactProjectedTypeNodeForm::Unsupported => return None,
            })
        },
        poll,
    )
}

/// The exact persisted intrinsic descriptor associated with one semantic type
/// identity in a selected operation.
///
/// The identity is retained from the intrinsic frontier value itself. It is
/// never reconstructed from the spelling, which keeps this metadata correct
/// for language-specific spellings and for descriptors shared by several
/// frontier values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactIntrinsicTypeDescriptor {
    pub identity: SemanticId,
    pub kind: IntrinsicTypeKind,
    pub spelling: Box<str>,
}

impl FactIntrinsicTypeDescriptor {
    pub const fn identity(&self) -> SemanticId {
        self.identity
    }

    pub const fn kind(&self) -> IntrinsicTypeKind {
        self.kind
    }

    pub fn spelling(&self) -> &str {
        &self.spelling
    }
}

/// Operation-local work performed by one fact-aware reverse query.
///
/// These counters observe execution only. They do not participate in semantic
/// answers, completion evidence, snapshots, or caches. A caller supplies a
/// fresh default value to the fact-aware reverse evaluator
/// and may inspect partial work even when the query is cancelled or returns a
/// store error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FactReverseResolutionMetrics {
    pub demanded_definition_count: usize,
    pub raw_reverse_batch_count: usize,
    pub narrowed_distinct_candidate_count: usize,
    pub issued_reference_seed_count: usize,
    pub full_fact_evaluation_count: usize,
    pub published_reference_count: usize,
}

/// Fact evaluations the reverse route has issued since the last reset.
///
/// One evaluation is one point request. Reverse confirmation issues one per
/// candidate blob and crate root, for every reference site that blob holds at
/// once, so this stays constant as the number of reference sites inside a file
/// grows. That is the work-constancy property issue #1219 states, restated on
/// the work the native route does now that it reads rows instead of re-parsing
/// each file per site.
pub static REVERSE_FACT_EVALUATIONS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Reverse fact evaluations since the last reset. See [`REVERSE_FACT_EVALUATIONS`].
#[cfg(any(test, feature = "test-support"))]
pub fn reverse_fact_evaluation_count_for_test() -> usize {
    REVERSE_FACT_EVALUATIONS.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(any(test, feature = "test-support"))]
pub fn reset_reverse_fact_evaluation_count_for_test() {
    REVERSE_FACT_EVALUATIONS.store(0, std::sync::atomic::Ordering::Relaxed);
}

impl FactReverseResolutionMetrics {
    pub fn for_row_candidates(candidates: usize, evaluations: usize, published: usize) -> Self {
        REVERSE_FACT_EVALUATIONS.fetch_add(evaluations, std::sync::atomic::Ordering::Relaxed);
        assert!(published <= candidates);
        // One evaluation is one point request. Reverse confirmation issues one
        // per candidate blob and crate root for all of that blob's sites, so
        // evaluations no longer track candidates one for one. A soft time
        // budget can stop before the first request; only published candidates
        // require an evaluation.
        assert!(published == 0 || evaluations > 0);
        Self {
            demanded_definition_count: 1,
            raw_reverse_batch_count: 1,
            narrowed_distinct_candidate_count: candidates,
            issued_reference_seed_count: candidates,
            full_fact_evaluation_count: evaluations,
            published_reference_count: published,
        }
    }
    pub const fn demanded_definition_count(&self) -> usize {
        self.demanded_definition_count
    }

    pub const fn raw_reverse_batch_count(&self) -> usize {
        self.raw_reverse_batch_count
    }

    pub const fn narrowed_distinct_candidate_count(&self) -> usize {
        self.narrowed_distinct_candidate_count
    }

    pub const fn issued_reference_seed_count(&self) -> usize {
        self.issued_reference_seed_count
    }

    pub const fn full_fact_evaluation_count(&self) -> usize {
        self.full_fact_evaluation_count
    }

    pub const fn published_reference_count(&self) -> usize {
        self.published_reference_count
    }

    pub fn assert_fresh(&self) {
        super::assert_fresh_metrics_sink(
            self,
            "fact reverse metrics sink must be fresh and default-valued",
        );
    }

    pub fn record_demanded_definition(&mut self) {
        self.demanded_definition_count = self
            .demanded_definition_count
            .checked_add(1)
            .expect("demanded definition count must fit usize");
    }

    pub fn record_raw_reverse_batch(&mut self) {
        self.raw_reverse_batch_count = self
            .raw_reverse_batch_count
            .checked_add(1)
            .expect("raw reverse batch count must fit usize");
    }

    pub fn record_narrowed_distinct_candidate(&mut self) {
        self.narrowed_distinct_candidate_count = self
            .narrowed_distinct_candidate_count
            .checked_add(1)
            .expect("narrowed distinct candidate count must fit usize");
    }

    pub fn record_issued_reference_seeds(&mut self, count: usize) {
        self.issued_reference_seed_count = self
            .issued_reference_seed_count
            .checked_add(count)
            .expect("issued reference seed count must fit usize");
    }

    pub fn record_full_fact_evaluation(&mut self) {
        self.full_fact_evaluation_count = self
            .full_fact_evaluation_count
            .checked_add(1)
            .expect("full fact evaluation count must fit usize");
    }

    pub fn record_published_references(&mut self, count: usize) {
        self.published_reference_count = self
            .published_reference_count
            .checked_add(count)
            .expect("published reference count must fit usize");
    }
}

impl super::worker_answer::WorkerAnswer for FactResolutionAnswer {
    fn translate(self, translation: &impl super::ResolutionIdentityTranslation) -> Self {
        use super::SpliceMount;
        let Self {
            query_obligations,
            site_metadata,
            callable_receiver_dispositions,
            callable_candidate_applicability,
            call_target_boundary,
            application_completion,
            external_argument_reasons,
            external_call_binding_reasons,
            external_constructor_hierarchy_reasons,
            member_owners,
            member_rejections,
            model_member_selection,
            absent_member,
            type_bound_receiver,
            external_unindexed_receiver,
            untyped_receiver,
            observed_type_identity,
            binding,
            root_projections,
            projected_frontiers,
            projected_type_shapes,
            completion,
        } = self;
        Self {
            query_obligations,
            site_metadata: site_metadata.splice(translation),
            callable_receiver_dispositions: callable_receiver_dispositions
                .into_iter()
                .map(|value| {
                    let FactCallableReceiverTargetDisposition {
                        target,
                        disposition,
                    } = value;
                    FactCallableReceiverTargetDisposition {
                        target: translation.semantic(target),
                        disposition,
                    }
                })
                .collect(),
            callable_candidate_applicability: callable_candidate_applicability
                .into_iter()
                .map(|value| {
                    let FactCallableCandidateApplicability {
                        target,
                        verdict,
                        reason,
                        phase,
                        failing_argument,
                        traced_route,
                        fixed_array_invocation,
                    } = value;
                    FactCallableCandidateApplicability {
                        target: translation.semantic(target),
                        verdict,
                        reason,
                        phase,
                        failing_argument,
                        traced_route,
                        fixed_array_invocation,
                    }
                })
                .collect(),
            member_owners: member_owners
                .into_iter()
                .map(|value| value.splice(translation))
                .collect(),
            member_rejections: member_rejections
                .into_iter()
                .map(|value| {
                    let FactMemberRejection { owner, reason } = value;
                    FactMemberRejection {
                        owner: owner.splice(translation),
                        reason,
                    }
                })
                .collect(),
            model_member_selection: model_member_selection
                .map(|selection| Box::new(selection.splice(translation))),
            absent_member: absent_member.map(|value| {
                let FactAbsentMember { owners } = *value;
                Box::new(FactAbsentMember {
                    owners: owners.splice(translation),
                })
            }),
            type_bound_receiver,
            external_unindexed_receiver,
            untyped_receiver,
            observed_type_identity: observed_type_identity.splice(translation),
            call_target_boundary: call_target_boundary.splice(translation),
            application_completion: application_completion.splice(translation),
            external_argument_reasons: external_argument_reasons.splice(translation),
            external_call_binding_reasons: external_call_binding_reasons.splice(translation),
            external_constructor_hierarchy_reasons: external_constructor_hierarchy_reasons
                .splice(translation),
            binding: ResolutionAnswer::new(
                binding
                    .targets()
                    .iter()
                    .map(|id| id.splice(translation))
                    .collect::<Vec<_>>(),
                binding
                    .witnesses()
                    .iter()
                    .map(|witness| witness.splice(translation))
                    .collect::<Vec<_>>(),
                binding.completion().splice(translation),
            ),
            root_projections: root_projections.splice(translation),
            projected_frontiers: projected_frontiers.splice(translation),
            projected_type_shapes: projected_type_shapes.map(|value| {
                let FactProjectedTypeShapeSet { shapes } = *value;
                Box::new(FactProjectedTypeShapeSet {
                    shapes: shapes
                        .into_iter()
                        .map(|value| {
                            let FactProjectedTypeShape {
                                output_slot,
                                root_slot,
                                nodes,
                                completion,
                                supported,
                            } = value;
                            FactProjectedTypeShape {
                                output_slot: translation.semantic(output_slot),
                                root_slot: translation.semantic(root_slot),
                                nodes: nodes
                                    .into_iter()
                                    .map(|value| {
                                        let FactProjectedTypeNode {
                                            slot,
                                            identity,
                                            layers,
                                            form,
                                        } = value;
                                        let form = match form {
                                            FactProjectedTypeNodeForm::Alias(id) => {
                                                FactProjectedTypeNodeForm::Alias(
                                                    translation.semantic(id),
                                                )
                                            }
                                            FactProjectedTypeNodeForm::Leaf => {
                                                FactProjectedTypeNodeForm::Leaf
                                            }
                                            FactProjectedTypeNodeForm::Slice(id) => {
                                                FactProjectedTypeNodeForm::Slice(
                                                    translation.semantic(id),
                                                )
                                            }
                                            FactProjectedTypeNodeForm::Channel {
                                                direction,
                                                element,
                                            } => FactProjectedTypeNodeForm::Channel {
                                                direction,
                                                element: translation.semantic(element),
                                            },
                                            FactProjectedTypeNodeForm::Array(id) => {
                                                FactProjectedTypeNodeForm::Array(
                                                    translation.semantic(id),
                                                )
                                            }
                                            FactProjectedTypeNodeForm::Map { key, value } => {
                                                FactProjectedTypeNodeForm::Map {
                                                    key: translation.semantic(key),
                                                    value: translation.semantic(value),
                                                }
                                            }
                                            FactProjectedTypeNodeForm::Applied(ids) => {
                                                FactProjectedTypeNodeForm::Applied(
                                                    ids.splice(translation),
                                                )
                                            }
                                            FactProjectedTypeNodeForm::Unsupported => {
                                                FactProjectedTypeNodeForm::Unsupported
                                            }
                                        };
                                        FactProjectedTypeNode {
                                            slot: translation.semantic(slot),
                                            identity: translation.semantic(identity),
                                            layers,
                                            form,
                                        }
                                    })
                                    .collect(),
                                completion: completion.splice(translation),
                                supported,
                            }
                        })
                        .collect(),
                })
            }),
            completion: completion.splice(translation),
        }
    }
}

impl super::SpliceMount for FactMemberOwner {
    fn splice<T: super::ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        use super::SpliceMount;
        let Self {
            target,
            owner,
            receiver,
            kind,
            route_kind,
            hierarchy_depth,
            owner_path,
            implementation_hop,
            go_interface_owner,
            go_receiver_preparation_cases,
            rust_receiver_deref_steps,
            rust_receiver_reference_depth,
            unproven_class_creation,
        } = self;
        Self {
            target: translation.semantic(*target),
            owner: translation.semantic(*owner),
            receiver: translation.semantic(*receiver),
            kind: *kind,
            route_kind: *route_kind,
            hierarchy_depth: *hierarchy_depth,
            owner_path: owner_path.splice(translation),
            implementation_hop: *implementation_hop,
            go_interface_owner: *go_interface_owner,
            go_receiver_preparation_cases: *go_receiver_preparation_cases,
            rust_receiver_deref_steps: *rust_receiver_deref_steps,
            rust_receiver_reference_depth: *rust_receiver_reference_depth,
            unproven_class_creation: unproven_class_creation
                .as_ref()
                .map(|reasons| reasons.splice(translation)),
        }
    }
}

impl FactResolutionAnswer {
    /// Preserve every selected fact while polling each variable-length payload.
    /// Used only when a suspended access row retains its exact reference reply.
    pub fn clone_with_poll(&self, cancelled: &mut impl FnMut() -> bool) -> Option<Self> {
        fn copy<T: Copy>(values: &[T], cancelled: &mut impl FnMut() -> bool) -> Option<Box<[T]>> {
            let mut out = Vec::with_capacity(values.len());
            for value in values {
                if cancelled() {
                    return None;
                }
                out.push(*value);
            }
            Some(out.into_boxed_slice())
        }
        fn owner(
            value: &FactMemberOwner,
            cancelled: &mut impl FnMut() -> bool,
        ) -> Option<FactMemberOwner> {
            Some(FactMemberOwner {
                owner_path: copy(&value.owner_path, cancelled)?,
                unproven_class_creation: value.unproven_class_creation.clone(),
                ..*value
            })
        }
        if cancelled() {
            return None;
        }
        let mut member_owners = Vec::with_capacity(self.member_owners.len());
        for value in &self.member_owners {
            if cancelled() {
                return None;
            }
            member_owners.push(owner(value, cancelled)?);
        }
        let mut member_rejections = Vec::with_capacity(self.member_rejections.len());
        for value in &self.member_rejections {
            if cancelled() {
                return None;
            }
            member_rejections.push(FactMemberRejection {
                owner: owner(&value.owner, cancelled)?,
                reason: value.reason,
            });
        }
        let absent_member = match &self.absent_member {
            Some(value) => Some(Box::new(FactAbsentMember {
                owners: copy(&value.owners, cancelled)?,
            })),
            None => None,
        };
        let mut projected_frontiers = Vec::with_capacity(self.projected_frontiers.len());
        for value in &self.projected_frontiers {
            if cancelled() {
                return None;
            }
            let mut unindexed_external = Vec::with_capacity(value.unindexed_external.len());
            for frontier in &value.unindexed_external {
                if cancelled() {
                    return None;
                }
                unindexed_external.push(frontier.clone());
            }
            projected_frontiers.push(TypedFrontierState {
                declared_type_edges: value.declared_type_edges.clone(),
                slot: value.slot,
                unindexed_external: unindexed_external.into_boxed_slice(),
                possible_values: copy(&value.possible_values, cancelled)?,
                completion: clone_resolution_completion_with_poll(&value.completion, cancelled)?,
            });
        }
        let projected_type_shapes = match &self.projected_type_shapes {
            None => None,
            Some(set) => {
                let mut shapes = Vec::with_capacity(set.shapes.len());
                for shape in &set.shapes {
                    if cancelled() {
                        return None;
                    }
                    let mut nodes = Vec::with_capacity(shape.nodes.len());
                    for node in &shape.nodes {
                        if cancelled() {
                            return None;
                        }
                        let form = match &node.form {
                            FactProjectedTypeNodeForm::Applied(values) => {
                                FactProjectedTypeNodeForm::Applied(copy(values, cancelled)?)
                            }
                            form => form.clone(),
                        };
                        nodes.push(FactProjectedTypeNode {
                            slot: node.slot,
                            identity: node.identity,
                            layers: node.layers,
                            form,
                        });
                    }
                    shapes.push(FactProjectedTypeShape {
                        output_slot: shape.output_slot,
                        root_slot: shape.root_slot,
                        nodes: nodes.into_boxed_slice(),
                        completion: clone_resolution_completion_with_poll(
                            &shape.completion,
                            cancelled,
                        )?,
                        supported: shape.supported,
                    });
                }
                Some(Box::new(FactProjectedTypeShapeSet {
                    shapes: shapes.into_boxed_slice(),
                }))
            }
        };
        Some(Self {
            site_metadata: self.site_metadata,
            callable_receiver_dispositions: copy(&self.callable_receiver_dispositions, cancelled)?,
            callable_candidate_applicability: copy(
                &self.callable_candidate_applicability,
                cancelled,
            )?,
            call_target_boundary: clone_resolution_completion_with_poll(
                &self.call_target_boundary,
                cancelled,
            )?,
            application_completion: match &self.application_completion {
                Some(value) => Some(clone_resolution_completion_with_poll(value, cancelled)?),
                None => None,
            },
            member_owners: member_owners.into_boxed_slice(),
            member_rejections: member_rejections.into_boxed_slice(),
            model_member_selection: match &self.model_member_selection {
                Some(selection) => {
                    let mut candidates = Vec::with_capacity(selection.candidates.len());
                    for candidate in &selection.candidates {
                        if cancelled() {
                            return None;
                        }
                        candidates.push(super::FactModelMember {
                            owners: copy(&candidate.owners, cancelled)?,
                            completion: clone_resolution_completion_with_poll(
                                &candidate.completion,
                                cancelled,
                            )?,
                            ..candidate.clone()
                        });
                    }
                    Some(Box::new(super::FactModelMemberSelection {
                        native_target_count: selection.native_target_count,
                        undeclared_owner: selection.undeclared_owner.clone(),
                        candidates,
                        completion: clone_resolution_completion_with_poll(
                            &selection.completion,
                            cancelled,
                        )?,
                    }))
                }
                None => None,
            },
            absent_member,
            type_bound_receiver: self.type_bound_receiver,
            external_unindexed_receiver: self.external_unindexed_receiver,
            untyped_receiver: self.untyped_receiver,
            observed_type_identity: self.observed_type_identity,
            external_argument_reasons: copy(&self.external_argument_reasons, cancelled)?,
            external_call_binding_reasons: copy(&self.external_call_binding_reasons, cancelled)?,
            external_constructor_hierarchy_reasons: copy(
                &self.external_constructor_hierarchy_reasons,
                cancelled,
            )?,
            query_obligations: self.query_obligations.clone_with_poll(cancelled)?,
            binding: self.binding.clone_with_poll(cancelled)?,
            root_projections: copy(&self.root_projections, cancelled)?,
            projected_frontiers: projected_frontiers.into_boxed_slice(),
            projected_type_shapes,
            completion: clone_resolution_completion_with_poll(&self.completion, cancelled)?,
        })
    }
    /// Construct the exact binding fact a keyed native summary proves. A name
    /// summary carries no type projections or member-owner facts, so those
    /// collections remain empty while the selected reference metadata and
    /// binding completion retain their ordinary contract.
    pub fn from_selected_summary_binding(
        site_metadata: FactReferenceSiteMetadata,
        targets: Vec<SemanticId>,
        completion: ResolutionCompletion,
    ) -> Self {
        Self {
            query_obligations: crate::resolution::QueryObligations::empty(),
            site_metadata: Some(site_metadata),
            callable_receiver_dispositions: Box::new([]),
            callable_candidate_applicability: Box::new([]),
            call_target_boundary: ResolutionCompletion::Complete,
            application_completion: None,
            external_argument_reasons: Box::new([]),
            external_call_binding_reasons: Box::new([]),
            external_constructor_hierarchy_reasons: Box::new([]),
            member_owners: Box::new([]),
            member_rejections: Box::new([]),
            model_member_selection: None,
            type_bound_receiver: false,
            external_unindexed_receiver: false,
            untyped_receiver: false,
            observed_type_identity: None,
            binding: ResolutionAnswer::new(targets, Vec::new(), completion.clone()),
            root_projections: Box::new([]),
            projected_frontiers: Box::new([]),
            projected_type_shapes: None,
            absent_member: None,
            completion,
        }
    }

    pub const fn site_metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.site_metadata
    }

    /// Combine evidence a selected language route established about this
    /// reference into both its binding and its overall completion.
    ///
    /// The graph answers what the fragment's own facts and the installed
    /// bridges say. A language route can know one more thing about the same
    /// reference -- that the name it spells is a path root the selection does
    /// not cover -- and a consumer reads that through the binding completion,
    /// the same place every other evidence about the binding arrives.
    #[doc(hidden)]
    pub fn combine_binding_completion(&mut self, evidence: &ResolutionCompletion) {
        self.binding = ResolutionAnswer::new(
            self.binding.targets().to_vec(),
            self.binding.witnesses().to_vec(),
            self.binding.completion().combine(evidence),
        );
        self.completion = self.completion.combine(evidence);
    }

    /// Discharge `reasons` from this reply's binding and overall completion, but
    /// only when that leaves the binding `Complete`; the answer is then a
    /// definition-only reply that keeps every other fact (member owners and
    /// rejections, query obligations, site metadata, and the binding's targets,
    /// witnesses, lookup decision and lexical choice coverage). Otherwise the answer is
    /// unchanged. Returns `None` when `cancelled` fires, `Some(applied)` otherwise.
    pub fn discharge_binding_reasons<P>(
        &mut self,
        reasons: &[ResolutionIncompleteReason],
        cancelled: &mut P,
    ) -> Option<bool>
    where
        P: FnMut() -> bool + ?Sized,
    {
        let binding = self
            .binding
            .completion()
            .without_reasons_with_poll(reasons, cancelled)?;
        if binding != ResolutionCompletion::Complete {
            return Some(false);
        }
        let completion = self
            .completion
            .without_reasons_with_poll(reasons, cancelled)?;
        // Change only the completion: rebuilding the binding with
        // `ResolutionAnswer::new` would drop its lookup decision and lexical
        // choice coverage, which the targets and witnesses still support.
        self.binding.completion = binding;
        self.completion = completion;
        Some(true)
    }

    /// The source declaration containing this reference occurrence.
    pub const fn reference_owner(&self) -> Option<Option<SemanticId>> {
        match self.site_metadata {
            Some(metadata) => metadata.reference_owner(),
            None => None,
        }
    }

    /// The source-syntax route that supplied this callable receiver.
    pub const fn callable_receiver_origin(&self) -> Option<ResolutionCallableReceiverOrigin> {
        match self.site_metadata {
            Some(metadata) => metadata.callable_receiver_origin(),
            None => None,
        }
    }

    /// Canonical per-target receiver dispositions for a callable answer.
    pub fn callable_receiver_dispositions(&self) -> &[FactCallableReceiverTargetDisposition] {
        &self.callable_receiver_dispositions
    }

    /// The selected target arrived through the implicit instance channel, with
    /// no competing static-import route or unresolved receiver evidence.
    pub fn proves_implicit_receiver(&self, target: SemanticId) -> bool {
        self.callable_receiver_origin() == Some(ResolutionCallableReceiverOrigin::Implicit)
            && self.callable_receiver_dispositions.iter().any(|entry| {
                entry.target() == target
                    && entry.disposition().channels() == FactCallableReceiverChannels::SelfReceiver
                    && entry.disposition().gap().is_none()
            })
    }

    /// Callable candidates classified by the selected native operation itself.
    /// The trace consumer may project these exact identities to source units;
    /// it must not rerun a language resolver to reconstruct the candidate set.
    pub fn callable_candidate_applicability(&self) -> &[FactCallableCandidateApplicability] {
        &self.callable_candidate_applicability
    }

    /// Evidence for the family of implementations that may execute a call.
    /// A complete declaration binding does not close a dynamic dispatch family.
    /// Type projections do not constrain this inventory; declaration lookup
    /// evidence and the language's implementation boundary do.
    pub fn call_target_completion(&self) -> ResolutionCompletion {
        self.binding
            .completion()
            .combine(&self.call_target_boundary)
    }

    /// Where the member lookup found each attributed candidate.
    ///
    /// This includes member candidates later rejected by call applicability,
    /// so a trace can retain their exact owner. A target reached lexically,
    /// through a module route, or through an import has no owner to name and
    /// is deliberately absent rather than claimed at depth zero.
    pub fn model_member_selection(&self) -> Option<&super::FactModelMemberSelection> {
        self.model_member_selection.as_deref()
    }

    pub fn member_owners(&self) -> &[FactMemberOwner] {
        &self.member_owners
    }

    pub fn member_rejections(&self) -> &[FactMemberRejection] {
        &self.member_rejections
    }

    /// The owner types whose member inventory this reference's lookup searched
    /// completely without finding the member: the absent-member fact.
    ///
    /// Non-empty only for a qualified member reference whose qualifier frontier
    /// is complete and made only of nominal types, and whose binding is empty
    /// and complete. Completeness is the proof of the inventory: an unindexed
    /// ancestor, an unresolved receiver, a producer-declared open member
    /// surface and any other open reason leave the binding incomplete, so none
    /// of them yields this fact. The check reads the binding as published, so
    /// evidence added after evaluation (a cycle gap, a language route's
    /// boundary) withdraws the fact.
    pub fn absent_member_owners(&self) -> &[SemanticId] {
        match &self.absent_member {
            Some(absent)
                if self.binding.targets().is_empty()
                    && self.binding.completion() == &ResolutionCompletion::Complete =>
            {
                &absent.owners
            }
            _ => &[],
        }
    }

    /// An observed transfer output, distinct from a binding projection producer.
    pub const fn observed_type_identity(&self) -> Option<SemanticId> {
        self.observed_type_identity
    }

    /// Whether this callable reference's receiver is an independent declared
    /// bound rather than one exact type.
    pub const fn type_bound_receiver(&self) -> bool {
        self.type_bound_receiver
    }

    /// Whether an unbound callable reference's receiver resolved only to an
    /// external, unindexed crate boundary (no resolved indexed/workspace
    /// nominal types and an `ExternalDeclaredUnindexed` open boundary on the
    /// receiver slot).
    pub const fn external_unindexed_receiver(&self) -> bool {
        self.external_unindexed_receiver
    }

    pub const fn binding(&self) -> &ResolutionAnswer {
        &self.binding
    }

    pub fn projected_frontiers(&self) -> &[TypedFrontierState] {
        &self.projected_frontiers
    }

    #[doc(hidden)]
    pub fn projected_type_shapes(&self) -> &[FactProjectedTypeShape] {
        self.projected_type_shapes
            .as_deref()
            .map_or(&[], |projected| projected.shapes.as_ref())
    }

    /// Root binding projections retained with their structured semantic kind.
    ///
    /// `projected_frontiers()` remains available for callers that only need
    /// the resulting frontiers. Consumers that need to distinguish a declared
    /// value type, callable result type, or type identity must use these rows
    /// rather than infer meaning from output-slot order.
    pub fn projections(&self) -> &[LoweredBindingProjection] {
        &self.root_projections
    }

    /// Completeness of binding and every requested projection.
    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

/// One fully evaluated reference in an atomically staged fact batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactBatchedReferenceAnswer {
    pub dispatch_extensibility: Option<brokk_bifrost_core::analyzer::model::DispatchExtensibility>,
    pub reference: SemanticId,
    pub answer: FactResolutionAnswer,
    // A language projection may limit an open label to these declaration identities.
    // Some(empty) is a scoped open label with no selected candidate.
    pub scoped_withheld_targets: Option<Vec<SemanticId>>,
}

impl super::worker_answer::WorkerAnswer for FactBatchedReferenceAnswer {
    fn translate(self, translation: &impl super::ResolutionIdentityTranslation) -> Self {
        Self {
            dispatch_extensibility: self.dispatch_extensibility,
            reference: translation.semantic(self.reference),
            answer: self.answer.translate(translation),
            scoped_withheld_targets: self.scoped_withheld_targets.map(|targets| {
                targets
                    .into_iter()
                    .map(|target| translation.semantic(target))
                    .collect()
            }),
        }
    }
}

impl FactBatchedReferenceAnswer {
    /// Selected source receiver openness, independent of binding identity.
    pub const fn dispatch_extensibility(
        &self,
    ) -> Option<brokk_bifrost_core::analyzer::model::DispatchExtensibility> {
        self.dispatch_extensibility
    }

    pub const fn reference(&self) -> SemanticId {
        self.reference
    }

    pub const fn site_metadata(&self) -> Option<FactReferenceSiteMetadata> {
        self.answer.site_metadata()
    }

    /// The source declaration containing this reference occurrence.
    ///
    /// The outer option is `None` when the producer did not publish source
    /// ownership. `Some(None)` explicitly means the reference is outside any
    /// declaration, while `Some(Some(_))` names its containing definition.
    pub const fn reference_owner(&self) -> Option<Option<SemanticId>> {
        self.answer.reference_owner()
    }

    /// The source-syntax route that supplied this callable receiver, when the
    /// language producer published that optional metadata.
    pub const fn callable_receiver_origin(&self) -> Option<ResolutionCallableReceiverOrigin> {
        self.answer.callable_receiver_origin()
    }

    pub fn callable_receiver_dispositions(&self) -> &[FactCallableReceiverTargetDisposition] {
        self.answer.callable_receiver_dispositions()
    }

    pub const fn answer(&self) -> &FactResolutionAnswer {
        &self.answer
    }

    pub fn scoped_withheld_targets(&self) -> Option<&[SemanticId]> {
        self.scoped_withheld_targets.as_deref()
    }
}

/// One bounded, fragment-owned stage of fully evaluated references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactReferenceBatchAnswer {
    pub fragment: BindingFragmentId,
    pub answers: Box<[FactBatchedReferenceAnswer]>,
    pub completion: ResolutionCompletion,
}

impl super::worker_answer::WorkerAnswer for FactReferenceBatchAnswer {
    fn translate(self, translation: &impl super::ResolutionIdentityTranslation) -> Self {
        use super::SpliceMount;
        Self {
            fragment: translation.fragment(self.fragment),
            answers: self
                .answers
                .into_vec()
                .into_iter()
                .map(|answer| answer.translate(translation))
                .collect(),
            completion: self.completion.splice(translation),
        }
    }
}

impl FactReferenceBatchAnswer {
    pub fn with_dispatch_extensibility(
        mut self,
        mut dispatch: impl FnMut(
            SemanticId,
        )
            -> Option<brokk_bifrost_core::analyzer::model::DispatchExtensibility>,
    ) -> Self {
        for answer in &mut self.answers {
            answer.dispatch_extensibility = dispatch(answer.reference);
        }
        self
    }

    pub const fn fragment(&self) -> BindingFragmentId {
        self.fragment
    }

    pub fn answers(&self) -> &[FactBatchedReferenceAnswer] {
        &self.answers
    }

    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

/// Atomic answers for explicitly requested roots, potentially in different fragments.
/// Successful completion is owned by each item. Cancellation publishes no items
/// and retains the evidence decoded for the whole admitted seed batch.
pub struct FactReferenceQueryBatchAnswer {
    pub answers: Box<[FactBatchedReferenceAnswer]>,
    pub completion: ResolutionCompletion,
}

impl FactReferenceQueryBatchAnswer {
    pub fn answers(&self) -> &[FactBatchedReferenceAnswer] {
        &self.answers
    }

    pub fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

/// Completion and exact staged cardinalities for one broad fact operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactResolutionBatchSummary {
    pub completion: ResolutionCompletion,
    pub reference_enumeration_completion: ResolutionCompletion,
    pub reference_count: usize,
    pub batch_count: usize,
    pub root_binding_metrics: ResolutionBatchMetrics,
}

impl super::worker_answer::WorkerAnswer for FactResolutionBatchSummary {
    fn translate(self, translation: &impl super::ResolutionIdentityTranslation) -> Self {
        use super::SpliceMount;
        Self {
            completion: self.completion.splice(translation),
            reference_enumeration_completion: self
                .reference_enumeration_completion
                .splice(translation),
            reference_count: self.reference_count,
            batch_count: self.batch_count,
            root_binding_metrics: self.root_binding_metrics,
        }
    }
}

/// One target and its exact reverse answer inside a bounded plural operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactTargetReferenceAnswer {
    pub definition: SemanticId,
    pub answer: ReferenceSearchAnswer,
    pub bindings: Box<[FactReverseReferenceBinding]>,
    pub metrics: FactReverseResolutionMetrics,
}

impl FactTargetReferenceAnswer {
    pub const fn definition(&self) -> SemanticId {
        self.definition
    }

    pub const fn answer(&self) -> &ReferenceSearchAnswer {
        &self.answer
    }

    /// The forward-validation identities and completion for each reverse
    /// reference retained by this target answer.
    pub fn bindings(&self) -> &[FactReverseReferenceBinding] {
        &self.bindings
    }

    pub const fn metrics(&self) -> FactReverseResolutionMetrics {
        self.metrics
    }

    pub fn into_parts(
        self,
    ) -> (
        SemanticId,
        ReferenceSearchAnswer,
        Box<[FactReverseReferenceBinding]>,
        FactReverseResolutionMetrics,
    ) {
        (self.definition, self.answer, self.bindings, self.metrics)
    }
}

/// Forward evidence for one reverse reference candidate.
///
/// `definitions` is the complete target set produced by the mandatory
/// forward validation for `reference`, not merely the reverse target that
/// selected it. This keeps ambiguous bindings explicit to callers while
/// preserving the completion that belongs to that source site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactReverseReferenceBinding {
    pub type_bound_receiver: bool,
    pub type_identity_observation: bool,
    pub query_obligations: super::QueryObligations,
    pub reference: SemanticId,
    pub definitions: Box<[SemanticId]>,
    pub completion: ResolutionCompletion,
}

impl super::SpliceMount for FactReverseReferenceBinding {
    fn splice<T: super::ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        use super::SpliceMount;
        Self {
            type_bound_receiver: self.type_bound_receiver,
            type_identity_observation: self.type_identity_observation,
            query_obligations: self.query_obligations.clone(),
            reference: translation.semantic(self.reference),
            definitions: self
                .definitions
                .iter()
                .map(|&id| translation.semantic(id))
                .collect(),
            completion: self.completion.splice(translation),
        }
    }
}

impl FactReverseReferenceBinding {
    pub fn with_alternatives(
        mut self,
        definitions: Vec<SemanticId>,
        completion: ResolutionCompletion,
    ) -> Self {
        self.definitions = definitions.into_boxed_slice();
        self.completion = completion;
        self
    }
    pub fn from_forward(reference: SemanticId, answer: &FactResolutionAnswer) -> Self {
        Self {
            type_bound_receiver: answer.type_bound_receiver,
            type_identity_observation: answer.observed_type_identity.is_some(),
            query_obligations: answer.query_obligations.clone(),
            reference,
            definitions: answer.binding.targets().into(),
            completion: answer.binding.completion().clone(),
        }
    }
    pub const fn type_identity_observation(&self) -> bool {
        self.type_identity_observation
    }

    pub fn query_obligations(&self) -> &super::QueryObligations {
        &self.query_obligations
    }

    /// Independent declared bounds, rather than ambiguous lexical alternatives.
    pub const fn type_bound_receiver(&self) -> bool {
        self.type_bound_receiver
    }

    pub const fn reference(&self) -> SemanticId {
        self.reference
    }

    pub fn definitions(&self) -> &[SemanticId] {
        &self.definitions
    }

    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

/// Atomic output of one bounded plural reverse operation.
///
/// Successful items preserve caller order. Cancellation clears the entire item
/// set and retains the completion evidence returned by every finished target
/// together with one cancellation operand, so no target prefix can be treated
/// as a complete reverse result. On success, batch completion is `Complete`;
/// each item's completion remains the sole authority for that target's reverse
/// semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactTargetReferenceBatchAnswer {
    pub answers: Box<[FactTargetReferenceAnswer]>,
    pub completion: ResolutionCompletion,
}

impl FactTargetReferenceBatchAnswer {
    pub fn answers(&self) -> &[FactTargetReferenceAnswer] {
        &self.answers
    }

    pub fn into_answers(self) -> Box<[FactTargetReferenceAnswer]> {
        self.answers
    }

    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }
}

impl FactResolutionBatchSummary {
    #[doc(hidden)]
    pub fn empty() -> Self {
        Self {
            completion: ResolutionCompletion::Complete,
            reference_enumeration_completion: ResolutionCompletion::Complete,
            reference_count: 0,
            batch_count: 0,
            root_binding_metrics: ResolutionBatchMetrics::default(),
        }
    }
    #[doc(hidden)]
    pub fn accumulate(&mut self, other: Self) {
        self.completion = self.completion.combine(&other.completion);
        self.reference_enumeration_completion = self
            .reference_enumeration_completion
            .combine(&other.reference_enumeration_completion);
        self.reference_count += other.reference_count;
        self.batch_count += other.batch_count;
        self.root_binding_metrics
            .accumulate(other.root_binding_metrics);
    }

    /// Add one caller-owned incompleteness to this summary's binding
    /// completion. A graph projection that could not draw an endpoint says so
    /// here instead of failing the request that asked for the graph.
    #[doc(hidden)]
    pub fn include_completion(&mut self, completion: &ResolutionCompletion) {
        self.completion = self.completion.combine(completion);
    }

    pub const fn completion(&self) -> &ResolutionCompletion {
        &self.completion
    }

    /// Whether the selected source enumerated the complete reference
    /// inventory. This is intentionally separate from binding and typed-state
    /// incompleteness accumulated in [`Self::completion`].
    pub const fn reference_enumeration_completion(&self) -> &ResolutionCompletion {
        &self.reference_enumeration_completion
    }

    pub const fn reference_count(&self) -> usize {
        self.reference_count
    }

    pub const fn batch_count(&self) -> usize {
        self.batch_count
    }

    /// Work performed by the shared unqualified lexical root batches.
    pub const fn root_binding_metrics(&self) -> ResolutionBatchMetrics {
        self.root_binding_metrics
    }
}

/// One slot's selected, query-local proof in this operation's identity space.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedSlotEvidence {
    pub slot: SemanticId,
    pub value: ResolutionSlotValue,
    pub completion: ResolutionCompletion,
}

/// One query-local receiver override, never persisted or reused across requests.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct SelectedReceiverSlotOverride {
    pub receiver: SelectedSlotEvidence,
    pub supporting_slots: Box<[SelectedSlotEvidence]>,
    pub language: ReceiverOverrideLanguage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ReceiverOverrideLanguage {
    Go(GoReceiverOverrideSidecar),
    Java(JavaReceiverOverrideSidecar),
}

/// One proved qualified-super receiver and the exact producer gap it owns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct JavaReceiverOverrideSidecar {
    pub callee: SemanticId,
    pub call: SemanticId,
    pub receiver_slot: SemanticId,
    pub receiver_gap: SemanticId,
}

/// Go's keyed declaration-chain evidence and callable-result identity.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct GoReceiverOverrideSidecar {
    /// Occurrence/declaration pairs installed as Complete lexical witnesses.
    pub reference_bindings: Box<[(SemanticId, SemanticId)]>,
    /// The terminal member is not bound directly: shared member lookup applies
    /// Go's method-set, interface-conflict and completeness rules. Interface
    /// dispatch is bounded in fact_resolution/go_methods.rs:555-609,
    /// independently of this retained pair (see #13345).
    pub query_binding: (SemanticId, SemanticId),
    /// The callable's declared first result, also the last supporting evidence.
    pub query_result_slot: Option<(SemanticId, ResolutionTypeRef)>,
}

/// An immediate edge retains its whole-type frontier for generic/base flow.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct NormalizedDirectParent {
    pub kind: Option<super::NominalSupertypeKind>,
    pub ordinal: u32,
    pub reference: SemanticId,
    pub frontier: SemanticId,
    pub targets: Box<[SemanticId]>,
    pub completion: ResolutionCompletion,
}

#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct NormalizedDirectParents {
    pub parents: Vec<NormalizedDirectParent>,
    pub completion: ResolutionCompletion,
}

/// Satisfaction is query evidence, never a persisted concrete/interface pair.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum GoMethodSatisfaction {
    Satisfies,
    DoesNotSatisfy,
    Inconclusive(&'static str),
}

/// One complete method-set selection for an interface contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GoMethodSelectionWitness {
    pub contract: SemanticId,
    pub required_method: SemanticId,
    pub selected_method: SemanticId,
    pub receiver: ResolutionTypeRef,
}

#[derive(Debug, Clone)]
pub struct GoInterfaceSatisfaction {
    pub owner: SemanticId,
    pub methods: Vec<SemanticId>,
    pub outcome: GoMethodSatisfaction,
    pub candidate_receivers: Vec<ResolutionTypeRef>,
    pub selection_witnesses: Vec<GoMethodSelectionWitness>,
    /// The queried method itself definitely fails the contract on every
    /// checked receiver form, so no type that promotes it can satisfy the
    /// interface either. Never set for a generic receiver.
    pub target_rejected: bool,
    /// The interface's own method set did not close in this file context.
    /// Another file context can still close it.
    pub interface_open: bool,
}

#[derive(Debug, Default)]
pub struct GoMethodReceiverCandidates {
    pub receivers: Vec<ResolutionTypeRef>,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct GoInterfaceMethodInventory {
    pub methods: Vec<super::fact_source::GoInterfaceMethod>,
    pub complete: bool,
}

#[derive(Debug, Clone)]
pub struct GoTypeSatisfaction {
    pub outcome: GoMethodSatisfaction,
    pub selections: Vec<(SemanticId, SemanticId)>,
}

impl SelectedReceiverSlotOverride {
    pub fn initial_evidence(&self) -> impl Iterator<Item = &SelectedSlotEvidence> {
        std::iter::once(&self.receiver).chain(self.supporting_slots.iter())
    }

    pub fn reapplication_evidence(&self) -> impl Iterator<Item = &SelectedSlotEvidence> {
        // Keep the original receiver, callable result, then peer order. A peer
        // can share an output slot, so the reconciliation order matters.
        let (peers, result) = match &self.language {
            ReceiverOverrideLanguage::Go(go) => {
                let result_count = usize::from(go.query_result_slot.is_some());
                self.supporting_slots
                    .split_at(self.supporting_slots.len() - result_count)
            }
            ReceiverOverrideLanguage::Java(_) => (&self.supporting_slots[..], &[][..]),
        };
        std::iter::once(&self.receiver).chain(result).chain(peers)
    }
}

impl ReceiverOverrideLanguage {
    pub fn initial_seed_value(&self, evidence: &SelectedSlotEvidence) -> ResolutionSlotValue {
        match self {
            // The Go builder already supplies terminal addressability true,
            // callable result false, and the exact declared peer value.
            Self::Go(_) | Self::Java(_) => evidence.value,
        }
    }

    pub fn reconcile(
        &self,
        evidence: &SelectedSlotEvidence,
        position: usize,
        existing_states: [Option<&TypedFrontierState>; 2],
    ) -> TypedFrontierState {
        match self {
            Self::Go(go) => go.reconcile(evidence, position, existing_states),
            Self::Java(java) => {
                let completion = existing_states
                    .into_iter()
                    .flatten()
                    .fold(evidence.completion.clone(), |completion, state| {
                        assert!(
                            state.possible_values().iter().all(|value| *value == evidence.value),
                            "selected Java receiver evidence agrees with existing slot values: {state:?}, {evidence:?}"
                        );
                        completion.combine(state.completion())
                    });
                let completion =
                    completion_without_unsupported_semantic(&completion, java.receiver_gap);
                TypedFrontierState::new(evidence.slot, [evidence.value], completion)
            }
        }
    }
}

impl GoReceiverOverrideSidecar {
    pub fn reconcile(
        &self,
        evidence: &SelectedSlotEvidence,
        position: usize,
        existing_states: [Option<&TypedFrontierState>; 2],
    ) -> TypedFrontierState {
        // Reapplication visits receiver, optional result, then peers. Use the
        // occurrence's position: a peer may share the receiver or result slot.
        let is_receiver = position == 0;
        let is_result = position == 1 && self.query_result_slot.is_some();
        let value = if is_receiver || is_result {
            let ty = evidence.value.ty();
            let mut addressable = if is_receiver { None } else { Some(false) };
            for state in existing_states.into_iter().flatten() {
                if state.possible_values().is_empty() {
                    continue;
                }
                let [value] = state.possible_values() else {
                    panic!("keyed Go receiver evidence selects one slot type: {state:?}");
                };
                assert_eq!(
                    value.ty(),
                    ty,
                    "keyed Go receiver evidence agrees with any existing slot type"
                );
                let Some(value_addressable) = value.addressable() else {
                    panic!("a Go receiver value slot contains a runtime value: {state:?}");
                };
                addressable.get_or_insert(value_addressable);
            }
            // Terminal receiver addressable: see "Go receiver addressability"
            // in go_receiver_anchor.rs.
            ResolutionSlotValue::runtime(ty, addressable.unwrap_or(true))
        } else {
            let value = evidence.value;
            let mut selected_value = value;
            for state in existing_states.into_iter().flatten() {
                if state.possible_values().is_empty() {
                    continue;
                }
                let [existing] = state.possible_values() else {
                    panic!("keyed Go receiver evidence selects one chain slot: {state:?}");
                };
                assert_eq!(
                    existing.ty(),
                    value.ty(),
                    "keyed Go receiver evidence agrees with any existing chain slot"
                );
                assert_eq!(
                    existing.addressable().is_some(),
                    value.addressable().is_some(),
                    "keyed Go receiver evidence agrees on slot value category"
                );
                selected_value = *existing;
            }
            selected_value
        };
        // Go's keyed proof replaces existing incomplete frontier completion
        // with its Complete per-slot evidence. This permission is Go-local;
        // the shared reapplication mechanism never chooses a completion.
        TypedFrontierState::new(evidence.slot, [value], evidence.completion.clone())
    }
}

pub fn completion_without_unsupported_semantic(
    completion: &ResolutionCompletion,
    semantic: SemanticId,
) -> ResolutionCompletion {
    let ResolutionCompletion::Incomplete(reasons) = completion else {
        return ResolutionCompletion::Complete;
    };
    reasons
        .without_reasons([ResolutionIncompleteReason::UnsupportedSemantic(semantic)])
        .map_or(
            ResolutionCompletion::Complete,
            ResolutionCompletion::Incomplete,
        )
}

/// Exact selected callable result-position counts and their completion evidence.
pub type SelectedCallableSignatureResultCounts = (Vec<(SemanticId, usize)>, ResolutionCompletion);
