//! One mounted view of an unmounted blob interior.
//!
//! An interior is produced once per content, under
//! [`BindingFragmentId::unmounted`], and shared by every selection that mounts
//! that content: the cache key is the mount's content digest, and its pages
//! are `Arc`-shared, so a cache read is a pointer clone. What the engine holds
//! is a mounted identity, `(mount ordinal, catalog position)`, and what the
//! interior holds is the same catalog position under the unmounted ordinal.
//! The difference is the mount's ordinal and nothing else.
//!
//! [`Mounted`] is where that difference is applied. It is a forwarding
//! decorator over an unmounted source, implementing both reader traits, and
//! each of its ninety-one reader methods splices the identities that cross it:
//! arguments from the mount's ordinal to the unmounted one, results from the
//! unmounted one back to the mount's. The count of identities one seam call
//! carries is bounded by the call, where the count in a page is not, which is
//! why the splice is here and not over a whole cached page.
//!
//! The two directions are two translations, [`IntoInterior`] and
//! [`OutOfInterior`], and the deep walks they drive are the ones `remount.rs`
//! already writes for a catalog remount. A splice is a remount whose
//! translation is arithmetic instead of a map lookup, so the walks over paths,
//! completions and typed rows are written once and take either.

use std::sync::OnceLock;

use brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession;

use brokk_bifrost_core::CancellationToken;
use brokk_bifrost_core::hash::HashSet;
use brokk_bifrost_store_api::error::Result as StoreResult;
use brokk_bifrost_store_api::error::StoreError;

use super::batch_contracts::{
    BatchCandidateCompletionOutcome, BatchCandidateMatch, BatchCandidateOutcome,
    BatchCandidateRequest, BatchDefinitionNode, BatchEndpointClassification, BatchReferenceSeed,
    BatchResolutionFragmentSource, CandidatePathIdentity, ReferenceLocalPathEvidence,
    ReferenceSeed, ReferenceSeedBatch, ReferenceSeedReadOutcome, ReverseCandidateGapExclusionPlan,
    ReverseReferenceSeedRequest,
};
use super::common_lowering_dto::LoweredDeferredMemberOwner;
use super::fact_source::{
    CompanionTypeRelation, DeclarationAccessDecision, DeferredMemberOwnerLookupName,
    FactPageVisitor, FactReadOutcome, JvmAliasProperty, LoweredIntrinsicTypeDescriptor,
    LoweredRustDeclarationAuthority, LoweredRustReferenceContext, QualifiedRouteSlotLookup,
    RustImplementedTraits, SelectedGapReasonProvenance, SelectedJavaGapOccurrence,
    SelectedQualifiedRoute, SelectedTypeFrontierCompletion, SelectedTypedFactSource,
    SelectedTypedRow, TypedFactPageVisitor, TypedFactReadOutcome, TypedFactRequest,
};
use super::local_identity::{ResolutionIdentityTranslation, SelectedResolutionMountOrdinal};
use super::model::{
    BindingFragmentId, BindingNodeId, PartialPath, PartialPathId, ResolutionCompletion,
    ResolutionIdentityKind, ResolutionIncompleteReason, SemanticId, StackVariableId,
    TypeTransferRule, UNMOUNTED_ORDINAL,
};
use super::query_dto::ResolutionQuery;
use super::remount::{
    remount_binding_projection, remount_call_obligation, remount_callable_signature,
    remount_completion, remount_construction_requirement, remount_declaration_type,
    remount_declaration_visibility, remount_deferred_member_owner, remount_definition_property_gap,
    remount_endpoint, remount_intrinsic_seed, remount_member_owner, remount_member_scope,
    remount_path, remount_site_metadata, remount_supertype, remount_transfer,
    remount_type_transfer_rule, remount_typed_frontier,
};
use super::typed_lowering_dto::{
    LoweredBinaryOperation, LoweredBindingProjection, LoweredCallApplicabilityObligation,
    LoweredCallableSignatureProperty, LoweredConstructionRequirementProperty,
    LoweredDeclarationTypeProperty, LoweredDeclarationVisibilityProperty,
    LoweredDeclaredTypeArgument, LoweredDefinitionPropertyGap, LoweredGenericFormal,
    LoweredGenericFormalDefault, LoweredGenericTypeAliasParameter, LoweredIntrinsicSeed,
    LoweredMemberOwnerProperty, LoweredMemberScopeProperty, LoweredQualifiedSeededRoute,
    LoweredSourceSupertypeProperty, LoweredSupertypeProperty, LoweredTypeArgument,
    LoweredTypeComponent, LoweredTypeProduction, LoweredTypeTransfer, LoweredTypedFrontier,
    LoweredUnderlyingType,
};

/// The token every splice walk runs under.
///
/// A splice translates the identities of one seam call, and a seam call's
/// identities are bounded by the call: one page of rows, one request batch,
/// one path. There is no interruption point inside work that small, and a
/// splice that stopped halfway would hand the engine a value with some of its
/// identities at one ordinal and the rest at another, which is worse than
/// finishing. The walks it reuses take a token because a whole-artifact
/// remount needs one.
fn uncancelled() -> &'static CancellationToken {
    static UNCANCELLED: OnceLock<CancellationToken> = OnceLock::new();
    UNCANCELLED.get_or_init(CancellationToken::default)
}

/// One of the four runtime identities, for the two arithmetic translations
/// below. Each is the same `u64` layout, so the splice is written once.
trait MountedIdentity: Copy {
    fn kind(self) -> ResolutionIdentityKind;
    fn operation_local(number: u64) -> Self;
    fn ordinal(self) -> Option<u32>;
    fn local_key(self) -> Option<u32>;
    fn local(ordinal: u32, local_key: u32) -> Self;
}

macro_rules! mounted_identity {
    ($name:ident) => {
        impl MountedIdentity for $name {
            fn kind(self) -> ResolutionIdentityKind {
                $name::kind(self)
            }

            fn ordinal(self) -> Option<u32> {
                $name::ordinal(self)
            }

            fn local_key(self) -> Option<u32> {
                $name::local_key(self)
            }

            fn local(ordinal: u32, local_key: u32) -> Self {
                $name::local(ordinal, local_key)
            }

            fn operation_local(number: u64) -> Self {
                $name::operation_local(number)
            }
        }
    };
}

mounted_identity!(SemanticId);
mounted_identity!(BindingNodeId);
mounted_identity!(PartialPathId);
mounted_identity!(StackVariableId);

/// The engine's identity as the interior holds it.
///
/// Only this mount's own identities are rewritten. An identity that belongs to
/// no file -- a shared name, a number the operation or the context minted, the
/// universal root -- means the same thing on both sides of the seam and is
/// carried through. An identity of *another* mount is left alone: the interior
/// has no entry at that ordinal, so the question answers negatively, which is
/// exactly what it answered when a mounted identity carried its mount's digest
/// as a prefix. Rewriting it would attribute another blob's key to this one.
#[derive(Debug, Clone, Copy)]
struct IntoInterior {
    ordinal: u32,
}

/// The interior's identity as the engine holds it.
///
/// An interior is produced unmounted, so every local identity it hands back
/// carries [`UNMOUNTED_ORDINAL`] and nothing else may. The assertion is the
/// check that the interior really was produced unmounted; without it an
/// interior produced under some other ordinal would hand the engine identities
/// attributed to the wrong blob and nothing would say so.
#[derive(Debug, Clone, Copy)]
struct OutOfInterior {
    ordinal: u32,
}

impl IntoInterior {
    fn map<T: MountedIdentity + std::fmt::Display>(&self, identity: T) -> T {
        match identity.kind() {
            ResolutionIdentityKind::Local if identity.ordinal() == Some(self.ordinal) => T::local(
                UNMOUNTED_ORDINAL,
                identity.local_key().expect("a local identity has a key"),
            ),
            _ => identity,
        }
    }
}

impl OutOfInterior {
    fn map<T: MountedIdentity + std::fmt::Display>(&self, identity: T) -> T {
        match identity.kind() {
            ResolutionIdentityKind::Local => {
                assert_eq!(
                    identity.ordinal(),
                    Some(UNMOUNTED_ORDINAL),
                    "an interior is produced unmounted, so every local identity it hands \
                     back is unmounted: {identity}"
                );
                T::local(
                    self.ordinal,
                    identity.local_key().expect("a local identity has a key"),
                )
            }
            _ => identity,
        }
    }
}

macro_rules! splice_translation {
    ($name:ident) => {
        impl ResolutionIdentityTranslation for $name {
            fn semantic(&self, semantic: SemanticId) -> SemanticId {
                self.map(semantic)
            }

            fn node(&self, node: BindingNodeId) -> BindingNodeId {
                self.map(node)
            }

            fn path(&self, path: PartialPathId) -> PartialPathId {
                self.map(path)
            }

            fn stack_variable(&self, variable: StackVariableId) -> StackVariableId {
                self.map(variable)
            }

            fn fragment(&self, fragment: BindingFragmentId) -> BindingFragmentId {
                self.fragment_of(fragment)
            }

            /// A reason an operation minted crosses the seam like any other
            /// value: the identity inside it is spliced and the reason keeps
            /// its kind.
            fn operation_local_reason(
                &self,
                reason: &ResolutionIncompleteReason,
            ) -> ResolutionIncompleteReason {
                match reason {
                    ResolutionIncompleteReason::ProviderPublicationChanged(semantic) => {
                        ResolutionIncompleteReason::ProviderPublicationChanged(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::CyclicPrefixDependency(semantic) => {
                        ResolutionIncompleteReason::CyclicPrefixDependency(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic) => {
                        ResolutionIncompleteReason::ReceiverBudgetExhausted(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::TimeBudgetExceeded(semantic) => {
                        ResolutionIncompleteReason::TimeBudgetExceeded(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::OverlayFrontierUnknown(semantic) => {
                        ResolutionIncompleteReason::OverlayFrontierUnknown(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::InactiveCfgTarget(semantic) => {
                        ResolutionIncompleteReason::InactiveCfgTarget(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::StoredGap { semantic, origin } => {
                        ResolutionIncompleteReason::StoredGap {
                            semantic: self.map(*semantic),
                            origin: *origin,
                        }
                    }
                    ResolutionIncompleteReason::Unclassified(semantic) => {
                        ResolutionIncompleteReason::Unclassified(self.map(*semantic))
                    }
                    ResolutionIncompleteReason::UnmountedFile { fragment } => {
                        ResolutionIncompleteReason::UnmountedFile {
                            fragment: self.fragment_of(*fragment),
                        }
                    }
                    other => panic!("only an operation-local reason reaches this arm: {other:?}"),
                }
            }
        }
    };
}

impl IntoInterior {
    fn fragment_of(&self, fragment: BindingFragmentId) -> BindingFragmentId {
        if fragment.ordinal() == self.ordinal {
            BindingFragmentId::unmounted()
        } else {
            fragment
        }
    }
}

impl OutOfInterior {
    fn fragment_of(&self, fragment: BindingFragmentId) -> BindingFragmentId {
        assert_eq!(
            fragment.ordinal(),
            UNMOUNTED_ORDINAL,
            "an interior is produced unmounted, so every fragment it names is \
             unmounted: {fragment}"
        );
        BindingFragmentId::at_ordinal(self.ordinal)
    }
}

splice_translation!(IntoInterior);
splice_translation!(OutOfInterior);

/// One value as it compares across two operations.
///
/// An `Operation` identity is a number the operation that minted it gave to a
/// structure it met, so it means nothing outside that operation: two
/// operations meeting the same structures in a different order give them
/// different numbers. A `Local` identity is its mount and its catalog
/// position, a `Shared` name is an interned id, and both mean the same thing
/// in every operation. So a comparison that crosses two operations compares
/// the first as its kind alone and the other two as themselves.
///
/// It is a translation, so it reaches every value the remount walks reach --
/// a completion's reasons, a path's precedence, a typed row -- through the
/// same [`SpliceMount`] the mount seam uses.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub struct OperationBlind;

#[cfg(any(test, feature = "test-support"))]
impl OperationBlind {
    fn map<T: MountedIdentity>(&self, identity: T) -> T {
        match identity.kind() {
            ResolutionIdentityKind::Operation => T::operation_local(0),
            _ => identity,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ResolutionIdentityTranslation for OperationBlind {
    fn fragment(&self, fragment: BindingFragmentId) -> BindingFragmentId {
        fragment
    }

    fn semantic(&self, semantic: SemanticId) -> SemanticId {
        self.map(semantic)
    }

    fn node(&self, node: BindingNodeId) -> BindingNodeId {
        self.map(node)
    }

    fn path(&self, path: PartialPathId) -> PartialPathId {
        self.map(path)
    }

    fn stack_variable(&self, variable: StackVariableId) -> StackVariableId {
        self.map(variable)
    }

    fn operation_local_reason(
        &self,
        reason: &ResolutionIncompleteReason,
    ) -> ResolutionIncompleteReason {
        match reason {
            ResolutionIncompleteReason::ProviderPublicationChanged(semantic) => {
                ResolutionIncompleteReason::ProviderPublicationChanged(self.map(*semantic))
            }
            ResolutionIncompleteReason::CyclicPrefixDependency(semantic) => {
                ResolutionIncompleteReason::CyclicPrefixDependency(self.map(*semantic))
            }
            ResolutionIncompleteReason::ReceiverBudgetExhausted(semantic) => {
                ResolutionIncompleteReason::ReceiverBudgetExhausted(self.map(*semantic))
            }
            ResolutionIncompleteReason::TimeBudgetExceeded(semantic) => {
                ResolutionIncompleteReason::TimeBudgetExceeded(self.map(*semantic))
            }
            ResolutionIncompleteReason::OverlayFrontierUnknown(semantic) => {
                ResolutionIncompleteReason::OverlayFrontierUnknown(self.map(*semantic))
            }
            ResolutionIncompleteReason::InactiveCfgTarget(semantic) => {
                ResolutionIncompleteReason::InactiveCfgTarget(self.map(*semantic))
            }
            ResolutionIncompleteReason::StoredGap { semantic, origin } => {
                ResolutionIncompleteReason::StoredGap {
                    semantic: self.map(*semantic),
                    origin: *origin,
                }
            }
            ResolutionIncompleteReason::Unclassified(semantic) => {
                ResolutionIncompleteReason::Unclassified(self.map(*semantic))
            }
            other => *other,
        }
    }
}

/// One value that crosses the mount seam, in either direction.
///
/// Every implementation is total over the value's identities: a field this
/// trait forgets is a field the engine reads at the wrong ordinal, so each
/// implementation names every field it carries.
#[doc(hidden)]
pub trait SpliceMount: Sized {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self;
}

macro_rules! splice_identity {
    ($name:ident, $method:ident) => {
        impl SpliceMount for $name {
            fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
                translation.$method(*self)
            }
        }
    };
}

splice_identity!(SemanticId, semantic);
splice_identity!(BindingNodeId, node);
splice_identity!(PartialPathId, path);
splice_identity!(StackVariableId, stack_variable);

impl SpliceMount for BindingFragmentId {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        translation.fragment(*self)
    }
}

/// One value the engine holds, as the mount's unmounted interior holds it.
///
/// This is the accessor half of the same splice [`Mounted`] applies to the
/// reader seam: `SelectedResolutionAuthority` answers about twenty questions
/// by hand rather than through a trait, and each one splices what it passes
/// down and what it hands back.
pub fn into_interior<V: SpliceMount>(value: &V, mount: SelectedResolutionMountOrdinal) -> V {
    value.splice(&IntoInterior {
        ordinal: mount.get(),
    })
}

/// One value an unmounted interior handed back, as the engine holds it.
pub fn out_of_interior<V: SpliceMount>(value: &V, mount: SelectedResolutionMountOrdinal) -> V {
    value.splice(&OutOfInterior {
        ordinal: mount.get(),
    })
}

/// A value whose type carries no runtime identity at all, so a splice of it is
/// itself. Naming them is what keeps a tuple or a row that mixes the two kinds
/// spliceable without a hand-written arm per shape.
macro_rules! splice_is_identity {
    ($($name:ty),* $(,)?) => {
        $(
            impl SpliceMount for $name {
                fn splice<T: ResolutionIdentityTranslation>(&self, _translation: &T) -> Self {
                    self.clone()
                }
            }
        )*
    };
}

splice_is_identity!(
    brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
    brokk_bifrost_core::analyzer::resolution_facts::ResolutionSiteId,
    brokk_bifrost_core::analyzer::resolution_facts::ResolutionScopeId,
    usize,
    i64,
    String,
);

impl<A: SpliceMount, B: SpliceMount, C: SpliceMount> SpliceMount for (A, B, C) {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        (
            self.0.splice(translation),
            self.1.splice(translation),
            self.2.splice(translation),
        )
    }
}

impl<V: SpliceMount> SpliceMount for Option<V> {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        self.as_ref().map(|value| value.splice(translation))
    }
}

impl<V: SpliceMount> SpliceMount for Vec<V> {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        self.iter().map(|value| value.splice(translation)).collect()
    }
}

impl<V: SpliceMount> SpliceMount for Box<[V]> {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        self.iter().map(|value| value.splice(translation)).collect()
    }
}

impl SpliceMount for super::FactReferenceSiteMetadata {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        remount_site_metadata(*self, translation)
    }
}

impl SpliceMount for super::ResolutionSlotValue {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        super::remount::remount_slot_value(*self, translation)
    }
}

impl SpliceMount for super::fact_source::ConditionalOwnerApplication {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            owner: translation.semantic(self.owner),
            partial: self.partial,
            complete_positions: self.complete_positions,
        }
    }
}

impl SpliceMount for super::fact_source::ConditionalOwnerApplicationInputs {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            outcome: self.outcome.splice(translation),
            application: self.application.splice(translation),
            unsupported_implicit_receiver: self.unsupported_implicit_receiver,
            ambiguous_application: self.ambiguous_application,
        }
    }
}

impl SpliceMount for super::fact_source::DeferredBaseReceiverIntentRead {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        match self {
            Self::NotProvided => Self::NotProvided,
            Self::Intent {
                receiver_slot,
                source_reference,
            } => Self::Intent {
                receiver_slot: translation.semantic(*receiver_slot),
                source_reference: translation.semantic(*source_reference),
            },
            Self::Open { slot, completion } => Self::Open {
                slot: translation.semantic(*slot),
                completion: completion.splice(translation),
            },
        }
    }
}

impl SpliceMount for super::fact_source::DeferredBaseReceiverCandidate {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            receiver_slot: translation.semantic(self.receiver_slot),
            source_reference: translation.semantic(self.source_reference),
            namespace: self.namespace,
            metadata: self.metadata.splice(translation),
        }
    }
}

impl SpliceMount for super::fact_source::DeferredBaseReceiverCandidatesRead {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            candidates: self
                .candidates
                .iter()
                .map(|row| row.splice(translation))
                .collect(),
            outcome: self.outcome.splice(translation),
        }
    }
}

struct MountedBaseIntentReader<'a> {
    reader: &'a dyn super::fact_source::DeferredBaseReceiverIntentReader,
    ordinal: u32,
}

impl super::fact_source::DeferredBaseReceiverIntentReader for MountedBaseIntentReader<'_> {
    fn candidates(
        &self,
        slot: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<super::fact_source::DeferredBaseReceiverCandidatesRead> {
        self.reader
            .candidates(
                slot.splice(&OutOfInterior {
                    ordinal: self.ordinal,
                }),
                cancellation,
            )
            .map(|read| {
                read.splice(&IntoInterior {
                    ordinal: self.ordinal,
                })
            })
    }
}

impl SpliceMount for super::receiver_dto::DeferredBaseReceiverRequest {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            receiver_slot: translation.semantic(self.receiver_slot),
            source_reference: translation.semantic(self.source_reference),
            owner: translation.semantic(self.owner),
            owner_application: translation.semantic(self.owner_application),
            completion: self.completion.splice(translation),
            provisional_reasons: self
                .provisional_reasons
                .iter()
                .map(|reason| translation.semantic(*reason))
                .collect(),
        }
    }
}

// An inner hook speaks interior identities, while its borrowed session reader
// belongs to the outer engine. Translate the callback in the reverse direction
// of the source call, then translate its answer back before the hook uses it.
struct MountedConditionalProofReader<'a> {
    reader: &'a dyn super::fact_source::ConditionalOwnerApplicationReader,
    ordinal: u32,
}
impl super::fact_source::ConditionalOwnerApplicationReader for MountedConditionalProofReader<'_> {
    fn owner_application(
        &self,
        slot: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        super::fact_source::ReceiptUse<super::fact_source::ConditionalOwnerApplicationInputs>,
    > {
        let input = slot.splice(&OutOfInterior {
            ordinal: self.ordinal,
        });
        self.reader
            .owner_application(input, cancellation)
            .map(|answer| super::fact_source::ReceiptUse {
                observation: answer.observation.splice(&IntoInterior {
                    ordinal: self.ordinal,
                }),
                receipt: answer.receipt,
                usable_receipt: answer.usable_receipt,
            })
    }

    fn owner_static_authority(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<super::fact_source::OwnerStaticAuthority> {
        let owner = owner.splice(&OutOfInterior {
            ordinal: self.ordinal,
        });
        self.reader.owner_static_authority(owner, cancellation)
    }
}

impl SpliceMount for super::ConditionalTypeSeedRead {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        match self {
            Self::Ready(seed) => Self::Ready(seed.splice(translation)),
            Self::Open { slot, completion } => Self::Open {
                slot: translation.semantic(*slot),
                completion: completion.splice(translation),
            },
            Self::NotProvided => Self::NotProvided,
        }
    }
}

impl SpliceMount for super::fact_source::ConditionalTypeProduction {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            output: translation.semantic(self.output),
            elements: self
                .elements
                .iter()
                .map(|&element| translation.semantic(element))
                .collect(),
            head: self.head,
            language: self.language,
        }
    }
}

impl SpliceMount for super::fact_source::ClosureBinderContext {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            binder: translation.semantic(self.binder),
            ordinal: self.ordinal,
            binder_count: self.binder_count,
            argument: translation.semantic(self.argument),
            callee_reference: translation.semantic(self.callee_reference),
        }
    }
}

impl SpliceMount for super::fact_source::FormalFunctionShapeType {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            slot: translation.semantic(self.slot),
            layers: self.layers,
        }
    }
}

impl SpliceMount for super::fact_source::FormalFunctionShape {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            owner: translation.semantic(self.owner),
            trait_head: translation.semantic(self.trait_head),
            parameters: self
                .parameters
                .iter()
                .map(|parameter| parameter.splice(translation))
                .collect(),
            result: self.result.map(|result| result.splice(translation)),
        }
    }
}

impl SpliceMount for super::ConditionalTypeSeed {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            slot: translation.semantic(self.slot),
            value: super::remount::remount_slot_value(self.value, translation),
            discharged_gap_reasons: self
                .discharged_gap_reasons
                .iter()
                .map(|&reason| translation.semantic(reason))
                .collect(),
            prerequisites: self
                .prerequisites
                .iter()
                .map(|&(reference, expected)| {
                    (
                        translation.semantic(reference),
                        translation.semantic(expected),
                    )
                })
                .collect(),
        }
    }
}

impl SpliceMount for super::TypedFrontierState {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        super::remount::remount_frontier_state(self, translation, uncancelled())
            .expect("a mount splice runs under an uncancelled token")
    }
}

impl SpliceMount for super::FactModelMemberSelection {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        let mut selection = self.clone();
        selection.completion = selection.completion.splice(translation);
        for candidate in &mut selection.candidates {
            candidate.target = candidate.target.splice(translation);
            candidate.owners = candidate.owners.splice(translation);
            let ty = candidate.receiver.ty();
            let ty = super::ResolutionTypeRef {
                identity: ty.identity().splice(translation),
                ..ty
            };
            candidate.receiver = match candidate.receiver {
                super::ResolutionSlotValue::TypeObject(_, obligation) => {
                    super::ResolutionSlotValue::TypeObject(ty, obligation)
                }
                super::ResolutionSlotValue::Runtime {
                    addressable,
                    obligation,
                    ..
                } => super::ResolutionSlotValue::Runtime {
                    ty,
                    addressable,
                    obligation,
                },
            };
            candidate.completion = candidate.completion.splice(translation);
        }
        selection
    }
}

impl<A: SpliceMount, B: SpliceMount> SpliceMount for (A, B) {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        (self.0.splice(translation), self.1.splice(translation))
    }
}

impl SpliceMount for super::fact_source::ImplicitAppendedBase {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            written_objects: self.written_objects,
            factory_unmodified: self.factory_unmodified,
            target: self.target.map(|target| translation.semantic(target)),
            suppressing_target: self
                .suppressing_target
                .map(|target| translation.semantic(target)),
            completion: self.completion.splice(translation),
        }
    }
}

impl SpliceMount for super::fact_source::ImplicitBaseInputs {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        use super::fact_source::{ImplicitBaseAuthority, SelectedTypedRowIdentity};
        let authority = |value: &ImplicitBaseAuthority| match value {
            ImplicitBaseAuthority::Selected(SelectedTypedRowIdentity::SelectedSource {
                fragment,
            }) => ImplicitBaseAuthority::Selected(SelectedTypedRowIdentity::SelectedSource {
                fragment: translation.fragment(*fragment),
            }),
            ImplicitBaseAuthority::Intrinsic { descriptor } => ImplicitBaseAuthority::Intrinsic {
                descriptor: translation.semantic(*descriptor),
            },
            value => value.clone(),
        };
        Self {
            base_preservation: self.base_preservation.as_ref().map(|guard| {
                super::fact_source::BasePreservationGuard {
                    references: guard
                        .references
                        .iter()
                        .map(|reference| translation.semantic(*reference))
                        .collect(),
                    terminal: guard.terminal,
                    absent_members: guard.absent_members,
                    enclosing_absent_members: guard.enclosing_absent_members,
                    completion: guard.completion.splice(translation),
                }
            }),
            written_inventory_complete: self.written_inventory_complete,
            written_base_count: self.written_base_count,
            creation: self.creation,
            root_object: self.root_object.as_ref().map(|root| {
                super::fact_source::ImplicitRootObject {
                    identity: translation.semantic(root.identity),
                    occurrence: translation.semantic(root.occurrence),
                    authority: authority(&root.authority),
                }
            }),
            authority: authority(&self.authority),
            completion: self.completion.splice(translation),
            decorators: self.decorators.splice(translation),
        }
    }
}

impl SpliceMount for ResolutionCompletion {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        remount_completion(self, translation, uncancelled())
            .expect("a mount splice runs under an uncancelled token")
    }
}

impl SpliceMount for super::model::WitnessStep {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        match self {
            Self::Node(node) => Self::Node(translation.node(*node)),
            Self::Candidate { semantic, outcome } => Self::Candidate {
                semantic: translation.semantic(*semantic),
                outcome: *outcome,
            },
            Self::Boundary { semantic, status } => Self::Boundary {
                semantic: translation.semantic(*semantic),
                status: *status,
            },
        }
    }
}

fn remount_native_defeated_imports<T: ResolutionIdentityTranslation>(
    routes: &super::model::NativeDefeatedImports,
    translation: &T,
) -> super::model::NativeDefeatedImports {
    // Operation-arena splices leave selected source tokens and lookup names
    // unchanged. Keep the common payload shared in that usual case.
    if routes.iter().all(|(token, _, path)| {
        translation.semantic(*token) == *token
            && path
                .iter()
                .all(|semantic| translation.semantic(*semantic) == *semantic)
    }) {
        return routes.clone();
    }
    routes
        .iter()
        .map(|(token, tier, path)| {
            (
                translation.semantic(*token),
                *tier,
                path.iter()
                    .map(|semantic| translation.semantic(*semantic))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            )
        })
        .collect::<Vec<_>>()
        .into()
}

impl SpliceMount for super::model::NativeSelectionProvenance {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            tier: self.tier,
            import_route: self.import_route.as_deref().map(|(token, route)| {
                Box::new((
                    translation.semantic(*token),
                    route
                        .iter()
                        .map(|semantic| translation.semantic(*semantic))
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                ))
            }),
            defeated_imports: remount_native_defeated_imports(&self.defeated_imports, translation),
            rejection_coverage: self.rejection_coverage,
        }
    }
}

impl SpliceMount for super::model::ResolutionWitness {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self::new(
            translation.semantic(self.reference()),
            translation.semantic(self.target()),
            self.steps()
                .iter()
                .map(|step| step.splice(translation))
                .collect::<Vec<_>>(),
            self.completion().splice(translation),
        )
        .with_native_provenance(
            self.native_provenance()
                .map(|value| Box::new(value.splice(translation))),
        )
        .with_rust_route_topology(self.rust_route_topology)
    }
}

impl SpliceMount for PartialPath {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        remount_path(self, translation, uncancelled())
            .expect("a mount splice runs under an uncancelled token")
    }
}

impl SpliceMount for super::HydratedCandidatePath {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            path: self.path.splice(translation),
            origin: self.origin,
        }
    }
}

impl SpliceMount for ResolutionQuery {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        ResolutionQuery::new(translation.semantic(self.reference()))
    }
}

impl SpliceMount for CandidatePathIdentity {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        CandidatePathIdentity::new(
            translation.fragment(self.fragment()),
            translation.path(self.path()),
        )
    }
}

impl SpliceMount for BatchCandidateMatch {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchCandidateMatch::new(self.candidate().splice(translation), self.request_ordinal())
    }
}

impl SpliceMount for BatchCandidateRequest {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchCandidateRequest::new(
            self.request_ordinal(),
            remount_endpoint(self.endpoint(), translation, uncancelled())
                .expect("a mount splice runs under an uncancelled token"),
        )
    }
}

impl SpliceMount for BatchCandidateCompletionOutcome {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchCandidateCompletionOutcome::new(
            self.branch_completions().len(),
            self.unconditional_completion().splice(translation),
            self.branch_completions()
                .iter()
                .map(|completion| completion.splice(translation)),
        )
    }
}

impl SpliceMount for BatchCandidateOutcome {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchCandidateOutcome::new(
            self.branch_completions().len(),
            self.matches()
                .iter()
                .map(|row| row.splice(translation))
                .collect(),
            self.unconditional_completion().splice(translation),
            self.branch_completions()
                .iter()
                .map(|completion| completion.splice(translation)),
        )
    }
}

impl SpliceMount for BatchDefinitionNode {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchDefinitionNode::new(
            translation.semantic(self.definition()),
            self.node().map(|node| translation.node(node)),
        )
    }
}

impl SpliceMount for BatchEndpointClassification {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchEndpointClassification::new_with_member_scope_owner(
            translation.node(self.node()),
            self.reference().map(|id| translation.semantic(id)),
            self.definition().map(|id| translation.semantic(id)),
            self.member_scope_owner().map(|id| translation.semantic(id)),
        )
        .with_go_definition_namespaces(self.go_definition_namespaces())
    }
}

impl SpliceMount for ReverseReferenceSeedRequest {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        ReverseReferenceSeedRequest::new(
            translation.semantic(self.reference()),
            translation.node(self.expected_node()),
        )
    }
}

impl SpliceMount for ReferenceSeed {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        ReferenceSeed::new_with_site_metadata(
            translation.fragment(self.fragment()),
            self.query().splice(translation),
            translation.node(self.node()),
            self.site_metadata()
                .map(|metadata| remount_site_metadata(metadata, translation)),
            self.completion().splice(translation),
        )
        .with_prefix_reference(
            self.prefix_reference()
                .map(|prefix| prefix.map(|prefix| translation.semantic(prefix))),
        )
        .with_language(self.language())
    }
}

impl SpliceMount for BatchReferenceSeed {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        BatchReferenceSeed::new(
            self.request_ordinal(),
            self.query().splice(translation),
            self.seed().map(|seed| seed.splice(translation)),
        )
    }
}

impl SpliceMount for ReferenceSeedReadOutcome {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        if self.is_exhausted() {
            ReferenceSeedReadOutcome::exhausted(
                self.rows()
                    .iter()
                    .map(|row| row.splice(translation))
                    .collect::<Vec<_>>(),
            )
        } else {
            ReferenceSeedReadOutcome::cancelled(self.evidence().splice(translation))
        }
    }
}

impl SpliceMount for ReferenceSeedBatch {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        ReferenceSeedBatch::new(self.seeds().iter().map(|seed| seed.splice(translation)))
    }
}

impl SpliceMount for TypeTransferRule {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        remount_type_transfer_rule(self, translation, uncancelled())
            .expect("a mount splice runs under an uncancelled token")
    }
}

impl SpliceMount for super::fact_source::TypedFactInventoryEvidence {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        match self {
            Self::Established(completion) => Self::Established(completion.splice(translation)),
            Self::Unestablished => Self::Unestablished,
        }
    }
}

impl SpliceMount for TypedFactReadOutcome {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        let evidence = self.evidence().splice(translation);
        let outcome = match self.terminal() {
            super::fact_source::TypedFactReadTerminal::Exhausted => {
                TypedFactReadOutcome::exhausted(evidence)
            }
            super::fact_source::TypedFactReadTerminal::Stopped => {
                TypedFactReadOutcome::stopped(evidence)
            }
            super::fact_source::TypedFactReadTerminal::Cancelled => {
                TypedFactReadOutcome::cancelled(evidence)
            }
        };
        outcome.with_inventory_evidence(self.inventory_evidence().splice(translation))
    }
}

impl SpliceMount for QualifiedRouteSlotLookup {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        QualifiedRouteSlotLookup::new(
            translation.semantic(self.qualifier_slot()),
            translation.semantic(self.lookup()),
        )
    }
}

impl SpliceMount for DeferredMemberOwnerLookupName {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        DeferredMemberOwnerLookupName::new(translation.semantic(self.lookup()))
    }
}

impl SpliceMount for SelectedQualifiedRoute {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        let row = self.row();
        SelectedQualifiedRoute::new(
            translation.fragment(self.fragment()),
            translation.node(self.reference_node()),
            LoweredQualifiedSeededRoute::new_with_source_lookup(
                translation.semantic(row.reference()),
                translation.semantic(row.qualifier_slot()),
                translation.semantic(row.lookup()),
                row.namespace(),
                translation.semantic(row.source_lookup()),
                row.precedence_ordinal(),
                translation.semantic(row.projection_output_slot()),
                row.projection_kind(),
                translation.semantic(row.coarse_gap_reason()),
                row.open_member_surface(),
            ),
        )
        .with_language(self.language())
    }
}

impl SpliceMount for SelectedGapReasonProvenance {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        SelectedGapReasonProvenance::new(
            translation.fragment(self.fragment()),
            translation.semantic(self.reason()),
            self.source_site(),
            self.origin(),
        )
    }
}

impl SpliceMount for SelectedTypeFrontierCompletion {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        let contributions = self
            .java_contributions()
            .iter()
            .map(|contribution| {
                let occurrence = match contribution.occurrence() {
                    SelectedJavaGapOccurrence::LoweredDigest(digest) => {
                        SelectedJavaGapOccurrence::LoweredDigest(digest)
                    }
                    SelectedJavaGapOccurrence::StoredMain { mount, gap } => {
                        SelectedJavaGapOccurrence::StoredMain {
                            mount: translation
                                .fragment(BindingFragmentId::at_ordinal(mount))
                                .ordinal(),
                            gap,
                        }
                    }
                    SelectedJavaGapOccurrence::Staged { producer, gap } => {
                        SelectedJavaGapOccurrence::Staged { producer, gap }
                    }
                };
                contribution.with_mounted_parts(
                    occurrence,
                    translation.fragment(contribution.fragment()),
                    translation.semantic(contribution.frontier()),
                    translation.semantic(contribution.reason()),
                )
            })
            .collect::<Vec<_>>();
        SelectedTypeFrontierCompletion::new(
            translation.fragment(self.fragment()),
            translation.semantic(self.frontier()),
            self.completion().splice(translation),
        )
        .with_java_contributions(contributions.into_boxed_slice())
    }
}

impl SpliceMount for JvmAliasProperty {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            definition: translation.semantic(self.definition),
            ..self.clone()
        }
    }
}

impl SpliceMount for CompanionTypeRelation {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        CompanionTypeRelation::new(
            translation.semantic(self.enclosing_type()),
            translation.semantic(self.companion_type()),
        )
    }
}

impl SpliceMount for ReferenceLocalPathEvidence {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        ReferenceLocalPathEvidence::new(
            remount_site_metadata(self.metadata(), translation),
            self.local_definitions()
                .iter()
                .map(|definition| translation.semantic(*definition))
                .collect(),
            self.prefix_local_definitions()
                .iter()
                .map(|definition| translation.semantic(*definition))
                .collect(),
            self.prefix_scope_spellings().to_vec(),
            self.scope_endpoints().to_vec(),
            self.reaches_root(),
            self.reaches_package_root_scope(),
        )
        .with_local_bindings_certified(self.local_bindings_certified())
        .with_definition_endpoints(
            self.definition_endpoints()
                .iter()
                .map(|(definition, node)| {
                    (translation.semantic(*definition), translation.node(*node))
                })
                .collect(),
        )
        .with_lexical_scopes(
            self.lexical_scopes()
                .iter()
                .map(|(scope, depth)| (translation.node(*scope), *depth))
                .collect(),
        )
        .with_ordered_checkpoint_ancestry(
            self.ordered_checkpoint_ancestry()
                .iter()
                .map(|(scope, depth)| (translation.node(*scope), *depth))
                .collect(),
        )
    }
}

impl SpliceMount for LoweredRustReferenceContext {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredRustReferenceContext::new(
            translation.semantic(self.reference()),
            self.source_site(),
            self.source_occurrence(),
            self.module_context(),
            self.module_declaration(),
        )
        .with_cfg_condition(self.cfg_condition().clone())
    }
}

impl SpliceMount for LoweredRustDeclarationAuthority {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredRustDeclarationAuthority::new(
            translation.semantic(self.definition()),
            self.source_site(),
            self.declaration(),
            self.visibility().cloned(),
            self.module_context(),
            self.module_declaration(),
        )
        .with_cfg_condition(self.cfg_condition().clone())
        .with_activation_reason(
            self.activation_reason()
                .map(|reason| translation.semantic(reason)),
        )
    }
}

macro_rules! splice_lowered_row {
    ($name:ty, $helper:ident) => {
        impl SpliceMount for $name {
            fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
                $helper(self, translation)
            }
        }
    };
    ($name:ty, $helper:ident, cancellable) => {
        impl SpliceMount for $name {
            fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
                $helper(self, translation, uncancelled())
                    .expect("a mount splice runs under an uncancelled token")
            }
        }
    };
}

splice_lowered_row!(LoweredTypedFrontier, remount_typed_frontier);
splice_lowered_row!(LoweredBindingProjection, remount_binding_projection);
splice_lowered_row!(LoweredDeclarationTypeProperty, remount_declaration_type);
splice_lowered_row!(
    LoweredDeclarationVisibilityProperty,
    remount_declaration_visibility
);
splice_lowered_row!(LoweredMemberScopeProperty, remount_member_scope);
splice_lowered_row!(LoweredMemberOwnerProperty, remount_member_owner);
splice_lowered_row!(
    LoweredConstructionRequirementProperty,
    remount_construction_requirement
);
splice_lowered_row!(LoweredSourceSupertypeProperty, remount_supertype);

splice_lowered_row!(
    LoweredDefinitionPropertyGap,
    remount_definition_property_gap
);
splice_lowered_row!(LoweredIntrinsicSeed, remount_intrinsic_seed, cancellable);

impl SpliceMount for LoweredIntrinsicTypeDescriptor {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredIntrinsicTypeDescriptor::new(
            translation.semantic(self.identity()),
            self.kind(),
            self.spelling(),
        )
    }
}
splice_lowered_row!(LoweredTypeTransfer, remount_transfer, cancellable);
impl SpliceMount for LoweredTypeProduction {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            output: translation.semantic(self.output),
            element: translation.semantic(self.element),
            constructor: self.constructor,
            length: self.length.clone(),
        }
    }
}

impl SpliceMount for LoweredBinaryOperation {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            output: translation.semantic(self.output),
            left: translation.semantic(self.left),
            right: translation.semantic(self.right),
            operator: self.operator,
        }
    }
}

impl SpliceMount for LoweredTypeComponent {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredTypeComponent::new(
            translation.semantic(self.container()),
            self.constructor(),
            self.kind(),
            translation.semantic(self.component()),
        )
    }
}

impl SpliceMount for LoweredDeclaredTypeArgument {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredDeclaredTypeArgument::new(
            translation.semantic(self.owner()),
            self.position(),
            translation.semantic(self.argument()),
        )
    }
}

impl SpliceMount for LoweredUnderlyingType {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredUnderlyingType::new(
            translation.semantic(self.definition()),
            translation.semantic(self.slot()),
        )
    }
}

impl SpliceMount for LoweredTypeArgument {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredTypeArgument::new(
            translation.semantic(self.application()),
            self.ordinal(),
            translation.semantic(self.argument()),
            self.layers(),
        )
    }
}

impl SpliceMount for LoweredGenericFormal {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredGenericFormal::new(
            translation.semantic(self.owner()),
            self.ordinal(),
            translation.semantic(self.parameter()),
        )
    }
}

impl SpliceMount for LoweredGenericFormalDefault {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredGenericFormalDefault::new(
            translation.semantic(self.owner()),
            self.ordinal(),
            translation.semantic(self.default()),
        )
    }
}

impl SpliceMount for LoweredGenericTypeAliasParameter {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        LoweredGenericTypeAliasParameter::new(
            translation.semantic(self.alias()),
            self.ordinal(),
            translation.semantic(self.parameter()),
            translation.semantic(self.target()),
            self.layers(),
        )
    }
}
splice_lowered_row!(
    LoweredCallApplicabilityObligation,
    remount_call_obligation,
    cancellable
);
splice_lowered_row!(
    LoweredCallableSignatureProperty,
    remount_callable_signature,
    cancellable
);

impl SpliceMount for LoweredDeferredMemberOwner {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        remount_deferred_member_owner(*self, translation)
    }
}

impl SpliceMount for super::fact_source::SelectedDeclarationModifier {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        Self {
            definition: translation.semantic(self.definition),
            partial: self.partial,
        }
    }
}

impl<R: SpliceMount> SpliceMount for SelectedTypedRow<R> {
    fn splice<T: ResolutionIdentityTranslation>(&self, translation: &T) -> Self {
        SelectedTypedRow::new(
            translation.fragment(self.fragment()),
            self.row().splice(translation),
        )
    }
}

/// One mounted reader over an unmounted interior source.
///
/// The ordinal is the only state. Everything else is forwarding. `S` is a
/// pointer to the source rather than the source itself, because what a mount
/// has in hand is the `Arc` the interior cache's page holds: wrapping one
/// costs the ordinal beside the pointer and nothing else.
struct RustCrateAccessArguments {
    base_blobs: Vec<(BindingFragmentId, i64)>,
    reference: Option<SelectedTypedRow<LoweredRustReferenceContext>>,
    definition: Option<SelectedTypedRow<LoweredRustDeclarationAuthority>>,
}

pub struct Mounted<S> {
    inner: S,
    ordinal: u32,
}

impl<S> Mounted<S> {
    pub fn at(inner: S, mount: SelectedResolutionMountOrdinal) -> Self {
        Self {
            inner,
            ordinal: mount.get(),
        }
    }

    pub const fn mount(&self) -> u32 {
        self.ordinal
    }

    pub const fn inner(&self) -> &S {
        &self.inner
    }

    const fn interior_translation(&self) -> IntoInterior {
        IntoInterior {
            ordinal: self.ordinal,
        }
    }

    const fn engine_translation(&self) -> OutOfInterior {
        OutOfInterior {
            ordinal: self.ordinal,
        }
    }

    /// One batch of arguments, as the interior holds them.
    fn arguments<V: SpliceMount>(&self, values: &[V]) -> Vec<V> {
        let translation = self.interior_translation();
        values
            .iter()
            .map(|value| value.splice(&translation))
            .collect()
    }

    /// One batch of results, as the engine holds them.
    fn results<V: SpliceMount>(&self, values: &[V]) -> Vec<V> {
        let translation = self.engine_translation();
        values
            .iter()
            .map(|value| value.splice(&translation))
            .collect()
    }

    fn result<V: SpliceMount>(&self, value: &V) -> V {
        value.splice(&self.engine_translation())
    }

    fn argument<V: SpliceMount>(&self, value: &V) -> V {
        value.splice(&self.interior_translation())
    }

    fn rust_crate_access_arguments(
        &self,
        base_blobs: &[(BindingFragmentId, i64)],
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> RustCrateAccessArguments {
        RustCrateAccessArguments {
            base_blobs: base_blobs
                .iter()
                .map(|&(fragment, blob)| (self.argument(&fragment), blob))
                .collect(),
            reference: reference.map(|row| self.argument(row)),
            definition: definition.map(|row| self.argument(row)),
        }
    }

    fn splice_rust_implemented_traits(
        &self,
        result: RustImplementedTraits,
    ) -> RustImplementedTraits {
        match result {
            RustImplementedTraits::Traits(traits) => {
                RustImplementedTraits::Traits(self.results(&traits))
            }
            RustImplementedTraits::Undecided(traits) => {
                RustImplementedTraits::Undecided(self.results(&traits))
            }
            other => other,
        }
    }
}

/// A batch method whose arguments and results are both slices of spliceable
/// values.
macro_rules! spliced_batch {
    ($method:ident ( $argument:ident : &[$argument_type:ty] $(,)? ) -> $return:ty) => {
        fn $method(
            &self,
            $argument: &[$argument_type],
            cancellation: &CancellationToken,
        ) -> StoreResult<$return> {
            let $argument = self.arguments($argument);
            let outcome = self.inner.$method(&$argument, cancellation)?;
            Ok(self.result(&outcome))
        }
    };
}

/// A method that streams `&[BatchCandidateMatch]` pages through a closure.
macro_rules! spliced_candidate_pages {
    ($method:ident $(, $extra:ident : $extra_type:ty)*) => {
        fn $method(
            &self,
            requests: &[BatchCandidateRequest],
            $($extra: $extra_type,)*
            cancellation: &CancellationToken,
            visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
        ) -> StoreResult<BatchCandidateCompletionOutcome> {
            let requests = self.arguments(requests);
            let mut splicing = |page: &[BatchCandidateMatch]| visitor(&self.results(page));
            let outcome = self
                .inner
                .$method(&requests, $($extra,)* cancellation, &mut splicing)?;
            Ok(self.result(&outcome))
        }
    };
}

impl<S> BatchResolutionFragmentSource for Mounted<S>
where
    S: std::ops::Deref,
    S::Target: BatchResolutionFragmentSource,
{
    fn go_import_publication(
        &self,
        definition: SemanticId,
    ) -> StoreResult<Option<super::selected_context::GoRemoteImportPublication>> {
        use super::selected_context::{GoImportPublication, GoRemoteImportPublication};
        use brokk_bifrost_core::analyzer::structural::resolution::BoundaryStatus;

        struct CheckedTranslation {
            ordinal: u32,
            invalid: std::cell::Cell<bool>,
        }
        impl CheckedTranslation {
            fn map<T: MountedIdentity + std::fmt::Display>(&self, identity: T) -> T {
                if identity.kind() == ResolutionIdentityKind::Local {
                    if identity.ordinal() != Some(UNMOUNTED_ORDINAL) {
                        self.invalid.set(true);
                        return identity;
                    }
                    T::local(
                        self.ordinal,
                        identity.local_key().expect("a local identity has a key"),
                    )
                } else {
                    identity
                }
            }
            fn fragment_of(&self, fragment: BindingFragmentId) -> BindingFragmentId {
                if fragment.ordinal() != UNMOUNTED_ORDINAL {
                    self.invalid.set(true);
                    fragment
                } else {
                    BindingFragmentId::at_ordinal(self.ordinal)
                }
            }
        }
        splice_translation!(CheckedTranslation);
        let incomplete = || GoRemoteImportPublication {
            imports: std::sync::Arc::new(GoImportPublication::default()),
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::OpenBoundary {
                    semantic: definition,
                    status: BoundaryStatus::ExternalDeclaredUnindexed,
                    provenance: None,
                },
            ]),
        };
        if definition.kind() == ResolutionIdentityKind::Local
            && definition.ordinal() != Some(self.ordinal)
        {
            return Ok(Some(incomplete()));
        }
        let inner_binder = self.argument(&definition);
        let Some(publication) = self.inner.go_import_publication(inner_binder)? else {
            return Ok(None);
        };
        let translation = CheckedTranslation {
            ordinal: self.ordinal,
            invalid: std::cell::Cell::new(false),
        };
        let mut imports = GoImportPublication::default();
        if let Some(evidence) = publication.imports.get(&inner_binder) {
            let mut remapped = std::collections::BTreeSet::new();
            for entry in evidence {
                let entry = entry.as_ref().map(|frontier| {
                    let mut frontier = frontier.clone();
                    frontier.member = frontier.member.map(|(fragment, lookup)| {
                        (translation.fragment(fragment), translation.semantic(lookup))
                    });
                    frontier
                });
                remapped.insert(entry);
            }
            imports.insert(translation.semantic(inner_binder), remapped);
        }
        // Stored-gap provenance is attached after remount and cannot cross this seam.
        if let ResolutionCompletion::Incomplete(reasons) = &publication.completion
            && reasons
                .iter()
                .any(|reason| matches!(reason, ResolutionIncompleteReason::StoredGap { .. }))
        {
            return Ok(Some(incomplete()));
        }
        let completion = publication.completion.splice(&translation);
        if translation.invalid.get() {
            return Ok(Some(incomplete()));
        }
        Ok(Some(GoRemoteImportPublication {
            imports: std::sync::Arc::new(imports),
            completion,
        }))
    }

    fn root_reference_token(
        &self,
        reference: SemanticId,
        candidate: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.inner.root_reference_token(
            self.argument(&reference),
            self.argument(&candidate),
            cancellation,
        )
    }

    fn jvm_selected_root_presence(
        &self,
        root_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<super::batch_contracts::JvmSelectedRootPresence> {
        self.inner
            .jvm_selected_root_presence(root_fqn, cancellation)
    }
    fn candidate_admission_session(&self) -> Option<&ResolutionSession> {
        self.inner.candidate_admission_session()
    }

    fn proof_identity_content_digest(
        &self,
        key: crate::resolution::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> brokk_bifrost_store_api::error::Result<Option<[u8; 32]>> {
        use super::ResolutionIdentityDigestKey as Key;
        let key = match key {
            Key::Semantic(value) => Key::Semantic(self.argument(&value)),
            Key::Node(value) => Key::Node(self.argument(&value)),
            Key::Path(value) => Key::Path(self.argument(&value)),
            Key::Fragment(value) => Key::Fragment(self.argument(&value)),
        };
        self.inner.proof_identity_content_digest(key, cancellation)
    }

    fn identity_content_digest(
        &self,
        key: super::ResolutionIdentityDigestKey,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        use super::ResolutionIdentityDigestKey as Key;
        let key = match key {
            Key::Semantic(value) => Key::Semantic(self.argument(&value)),
            Key::Node(value) => Key::Node(self.argument(&value)),
            Key::Path(value) => Key::Path(self.argument(&value)),
            Key::Fragment(value) => Key::Fragment(self.argument(&value)),
        };
        self.inner.identity_content_digest(key, cancellation)
    }

    /// The authority names a selection, not an identity, so there is nothing
    /// for this decorator to rebase: the inner source's answer is this one.
    fn selection_authority(&self) -> Option<super::batch_contracts::SeedReadAuthority> {
        self.inner.selection_authority()
    }

    fn admits_reverse_reference(&self, reference: SemanticId) -> bool {
        self.inner
            .admits_reverse_reference(self.argument(&reference))
    }

    fn scope_reverse_inventory_completion(
        &self,
        completion: &ResolutionCompletion,
    ) -> ResolutionCompletion {
        let completion = self.argument(completion);
        self.result(&self.inner.scope_reverse_inventory_completion(&completion))
    }

    fn namespace_definition_languages(&self) -> Vec<brokk_bifrost_core::analyzer::Language> {
        self.inner.namespace_definition_languages()
    }

    fn semantic_language_of(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::Language>> {
        self.inner
            .semantic_language_of(self.argument(&identity), cancellation)
    }

    fn universe_entry(
        &self,
        reference: SemanticId,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::universe::UniverseEntry>> {
        self.inner
            .universe_entry(self.argument(&reference), namespace, cancellation)
    }

    fn selected_universe_entry(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<crate::resolution::SelectedUniverseEntry>> {
        self.inner
            .selected_universe_entry(self.argument(&reference), cancellation)
            .map(|entry| {
                entry.map(|selected| super::SelectedUniverseEntry {
                    entry: selected.entry,
                    completion: self.result(&selected.completion),
                })
            })
    }

    fn intern_shared_name_digest(
        &self,
        digest: [u8; 32],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        Ok(self
            .inner
            .intern_shared_name_digest(digest, cancellation)?
            .map(|name| self.result(&name)))
    }

    fn shared_name_digest_for_identity(
        &self,
        identity: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<[u8; 32]>> {
        self.inner
            .shared_name_digest_for_identity(self.argument(&identity), cancellation)
    }

    fn supports_direct_type_shapes(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.inner
            .supports_direct_type_shapes(self.argument(&reference), cancellation)
    }

    fn supports_exact_type_argument_links(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.inner
            .supports_exact_type_argument_links(self.argument(&reference), cancellation)
    }

    fn supports_go_universe(&self) -> bool {
        self.inner.supports_go_universe()
    }

    fn go_package_inventory_complete(&self) -> Option<bool> {
        self.inner.go_package_inventory_complete()
    }

    fn go_package_inventory_complete_for_fragment(&self, fragment: BindingFragmentId) -> bool {
        self.inner
            .go_package_inventory_complete_for_fragment(self.argument(&fragment))
    }

    fn reference_seed(
        &self,
        query: ResolutionQuery,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceSeed>> {
        let query = self.argument(&query);
        Ok(self
            .inner
            .reference_seed(query, cancellation)?
            .map(|seed| self.result(&seed)))
    }

    fn lookup_reference_seeds(
        &self,
        queries: &[ResolutionQuery],
        cancellation: &CancellationToken,
    ) -> StoreResult<ReferenceSeedReadOutcome> {
        let queries = self.arguments(queries);
        let outcome = self.inner.lookup_reference_seeds(&queries, cancellation)?;
        Ok(self.result(&outcome))
    }

    fn reference_local_path_evidence(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<ReferenceLocalPathEvidence>> {
        let reference = self.argument(&reference);
        let evidence = self
            .inner
            .reference_local_path_evidence(reference, cancellation)?;
        Ok(evidence.map(|evidence| self.result(&evidence)))
    }

    fn lookup_definition_node(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<BindingNodeId>> {
        let definition = self.argument(&definition);
        Ok(self
            .inner
            .lookup_definition_node(definition, cancellation)?
            .map(|node| self.result(&node)))
    }

    spliced_batch!(lookup_definition_nodes(definitions: &[SemanticId]) -> Vec<BatchDefinitionNode>);

    spliced_batch!(
        issue_reverse_reference_seeds(
            requests: &[ReverseReferenceSeedRequest],
        ) -> Vec<ReferenceSeed>
    );

    spliced_batch!(
        scope_owners_for_heads(heads: &[BindingNodeId]) -> Vec<LoweredMemberScopeProperty>
    );

    spliced_batch!(
        classify_endpoint_nodes(nodes: &[BindingNodeId]) -> Vec<BatchEndpointClassification>
    );

    fn classify_endpoint_nodes_with_member_owners(
        &self,
        nodes: &[BindingNodeId],
        cancellation: &CancellationToken,
        member_owners: &mut super::batch_contracts::ClassificationMemberOwnerReader<'_>,
    ) -> StoreResult<Option<Vec<BatchEndpointClassification>>> {
        let nodes = self.arguments(nodes);
        let mut rebased_reader = |definitions: &[SemanticId]| {
            let definitions = self.results(definitions);
            member_owners(&definitions).map(|rows| rows.map(|rows| self.arguments(&rows)))
        };
        let rows = self.inner.classify_endpoint_nodes_with_member_owners(
            &nodes,
            cancellation,
            &mut rebased_reader,
        )?;
        Ok(rows.map(|rows| self.results(&rows)))
    }

    spliced_batch!(
        match_forward_candidates(requests: &[BatchCandidateRequest]) -> BatchCandidateOutcome
    );

    spliced_batch!(
        match_reverse_candidates(requests: &[BatchCandidateRequest]) -> BatchCandidateOutcome
    );

    spliced_batch!(
        hydrate_candidate_paths(
            candidates: &[CandidatePathIdentity],
        ) -> Vec<(CandidatePathIdentity, PartialPath)>
    );

    spliced_batch!(
        hydrate_candidate_paths_with_origin(
            candidates: &[CandidatePathIdentity],
        ) -> Vec<(
            CandidatePathIdentity,
            super::HydratedCandidatePath
        )>
    );

    fn visit_reference_seed_batches(
        &self,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        let mut splicing = |batch: &ReferenceSeedBatch| visitor(&self.result(batch));
        let completion = self.inner.visit_reference_seed_batches(
            maximum_batch_size,
            cancellation,
            &mut splicing,
        )?;
        Ok(self.result(&completion))
    }

    fn visit_reference_seed_batches_in_fragments(
        &self,
        fragments: &HashSet<BindingFragmentId>,
        maximum_batch_size: usize,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&ReferenceSeedBatch) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        let fragments = fragments
            .iter()
            .map(|fragment| self.argument(fragment))
            .collect::<HashSet<_>>();
        let mut splicing = |batch: &ReferenceSeedBatch| visitor(&self.result(batch));
        let completion = self.inner.visit_reference_seed_batches_in_fragments(
            &fragments,
            maximum_batch_size,
            cancellation,
            &mut splicing,
        )?;
        Ok(self.result(&completion))
    }

    spliced_candidate_pages!(visit_forward_candidate_match_pages);

    spliced_candidate_pages!(
        visit_forward_root_candidate_match_pages,
        mounts: Option<&[SelectedResolutionMountOrdinal]>
    );

    spliced_candidate_pages!(
        visit_forward_candidate_match_pages_limited,
        maximum_page_rows: usize,
        resolution_session: Option<&ResolutionSession>
    );

    spliced_candidate_pages!(visit_reverse_candidate_match_pages);

    fn visit_reverse_candidate_match_pages_with_gap_exclusions(
        &mut self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        self.visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
            requests,
            exclusions,
            cancellation,
            visitor,
        )
    }

    spliced_candidate_pages!(
        visit_reverse_root_candidate_match_pages,
        mounts: Option<&[SelectedResolutionMountOrdinal]>
    );

    fn visit_reverse_candidate_match_pages_with_gap_exclusions_shared(
        &self,
        requests: &[BatchCandidateRequest],
        exclusions: &mut ReverseCandidateGapExclusionPlan,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&[BatchCandidateMatch]) -> StoreResult<bool>,
    ) -> StoreResult<BatchCandidateCompletionOutcome> {
        if !exclusions.is_empty() {
            return Err(gap_exclusions_do_not_cross_a_mount());
        }
        self.visit_reverse_candidate_match_pages(requests, cancellation, visitor)
    }

    fn visit_type_transfer_rules(
        &self,
        source_slot: SemanticId,
        cancellation: &CancellationToken,
        visitor: &mut dyn FnMut(&TypeTransferRule) -> StoreResult<bool>,
    ) -> StoreResult<ResolutionCompletion> {
        let source_slot = self.argument(&source_slot);
        let mut splicing = |rule: &TypeTransferRule| visitor(&self.result(rule));
        let completion =
            self.inner
                .visit_type_transfer_rules(source_slot, cancellation, &mut splicing)?;
        Ok(self.result(&completion))
    }
}

/// A gap-exclusion plan is one operation's own value, reused across every raw
/// reverse batch and deliberately not cloneable, so its
/// `(fragment, gap reason)` identities cannot be spliced into an interior's
/// space and back without rewriting the caller's value under it. No source
/// below a mount supports the plan either: the reader trait's own default
/// refuses a nonempty one. This says so in the same place and for the reason
/// that belongs here.
fn gap_exclusions_do_not_cross_a_mount() -> StoreError {
    StoreError::new(
        "a mounted interior source does not support exact reverse candidate gap \
         exclusions: the plan's identities would have to cross the mount seam",
    )
}

/// A typed read keyed on a request batch, streaming rows through the caller's
/// page visitor. Thirty-four of the thirty-nine typed methods are this shape.
macro_rules! spliced_typed_pages {
    ($method:ident, $key:ty, $row:ty) => {
        fn $method(
            &self,
            request: TypedFactRequest<'_, $key>,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, $row>,
        ) -> StoreResult<TypedFactReadOutcome> {
            let keys = self.arguments(request.as_slice());
            let maximum_rows = visitor.maximum_rows();
            let mut splicing = |page: &[$row]| visitor.visit_page(&self.results(page));
            let mut inner = TypedFactPageVisitor::with_maximum_rows(&mut splicing, maximum_rows);
            let outcome =
                self.inner
                    .$method(TypedFactRequest::new(&keys), cancellation, &mut inner)?;
            Ok(self.result(&outcome))
        }
    };
}

/// A typed read with no request key: the question is the whole selection.
macro_rules! spliced_typed_inventory {
    ($method:ident, $row:ty) => {
        fn $method(
            &self,
            cancellation: &CancellationToken,
            visitor: &mut TypedFactPageVisitor<'_, $row>,
        ) -> StoreResult<TypedFactReadOutcome> {
            let maximum_rows = visitor.maximum_rows();
            let mut splicing = |page: &[$row]| visitor.visit_page(&self.results(page));
            let mut inner = TypedFactPageVisitor::with_maximum_rows(&mut splicing, maximum_rows);
            let outcome = self.inner.$method(cancellation, &mut inner)?;
            Ok(self.result(&outcome))
        }
    };
}

impl<S> SelectedTypedFactSource for Mounted<S>
where
    S: std::ops::Deref,
    S::Target: SelectedTypedFactSource,
{
    fn typed_selection_authority(&self) -> Option<[u8; 32]> {
        None
    }

    fn class_alias_source(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        Ok(self
            .inner
            .class_alias_source(self.argument(&definition), cancellation)?
            .map(|reference| self.result(&reference)))
    }
    fn base_preservation_reference_complete(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
        work: &mut dyn FnMut() -> bool,
    ) -> StoreResult<bool> {
        self.inner.base_preservation_reference_complete(
            self.argument(&reference),
            cancellation,
            work,
        )
    }
    fn base_preservation_members(
        &self,
        owner: SemanticId,
        members: &[&str],
        cancellation: &CancellationToken,
        work: &mut dyn FnMut() -> bool,
    ) -> StoreResult<Option<super::fact_source::BasePreservationMembers>> {
        let mut inventory = self.inner.base_preservation_members(
            self.argument(&owner),
            members,
            cancellation,
            work,
        )?;
        if let Some(inventory) = &mut inventory {
            for reference in inventory
                .mutation_receivers
                .iter_mut()
                .chain(inventory.terminal_mutation_receivers.iter_mut().flatten())
            {
                *reference = self.result(reference);
            }
        }
        Ok(inventory)
    }
    fn base_preservation_terminal_reference(
        &self,
        reference: SemanticId,
        terminal: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.inner.base_preservation_terminal_reference(
            self.argument(&reference),
            terminal,
            cancellation,
        )
    }
    fn base_preservation_terminal_owner(
        &self,
        owner: SemanticId,
        terminal: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.inner
            .base_preservation_terminal_owner(self.argument(&owner), terminal, cancellation)
    }
    fn selected_blob_for_fragment(
        &self,
        fragment: BindingFragmentId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<i64>>> {
        self.inner.selected_blob_for_fragment(
            self.interior_translation().fragment(fragment),
            cancellation,
        )
    }
    fn selected_blob_gap_reason_provenance(
        &self,
        blob: i64,
        fragment: BindingFragmentId,
        reasons: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SelectedGapReasonProvenance>>> {
        self.inner
            .selected_blob_gap_reason_provenance(
                blob,
                self.interior_translation().fragment(fragment),
                &self.arguments(reasons),
                cancellation,
            )
            .map(|rows| rows.map(|rows| self.results(&rows)))
    }
    fn jvm_external_owner_is_indexed(
        &self,
        owner: &super::ExternalOwnerIdentity,
    ) -> StoreResult<bool> {
        self.inner.jvm_external_owner_is_indexed(owner)
    }
    fn binary_operation_type_provider(
        &self,
    ) -> Option<&dyn crate::resolution::selected_type_reads::BinaryOperationTypeProvider> {
        self.inner.binary_operation_type_provider()
    }
    fn selected_type_heads(
        &self,
    ) -> Option<&dyn crate::resolution::selected_type_reads::SelectedTypeHeadSource> {
        self.inner.selected_type_heads()
    }
    fn conditional_type_productions(
        &self,
        slots: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::fact_source::ConditionalTypeProduction>> {
        Ok(self.results(
            &self
                .inner
                .conditional_type_productions(&self.arguments(slots), cancellation)?,
        ))
    }

    fn closure_binder_contexts(
        &self,
        binders: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::fact_source::ClosureBinderContext>> {
        Ok(self.results(
            &self
                .inner
                .closure_binder_contexts(&self.arguments(binders), cancellation)?,
        ))
    }

    fn formal_function_shapes(
        &self,
        owners: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::fact_source::FormalFunctionShape>> {
        Ok(self.results(
            &self
                .inner
                .formal_function_shapes(&self.arguments(owners), cancellation)?,
        ))
    }

    fn supports_conditional_type_seeds(&self) -> bool {
        self.inner.supports_conditional_type_seeds()
    }

    fn selected_access_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::fact_source::SelectedAccessReference>> {
        Ok(self
            .inner
            .selected_access_reference(
                self.interior_translation().semantic(reference),
                cancellation,
            )?
            .map(|mut row| {
                row.owner = row
                    .owner
                    .map(|owner| owner.map(|owner| self.result(&owner)));
                row
            }))
    }
    fn selected_access_declaration(
        &self,
        definition: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::fact_source::SelectedAccessDeclaration>> {
        Ok(self
            .inner
            .selected_access_declaration(
                self.interior_translation().semantic(definition),
                cancellation,
            )?
            .map(|mut row| {
                row.ordinary_owner = row.ordinary_owner.map(|owner| self.result(&owner));
                row
            }))
    }

    fn records_class_like_staticness(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
    ) -> bool {
        self.inner.records_class_like_staticness(language)
    }

    fn receiver_proof_services(
        &self,
    ) -> Option<&dyn crate::resolution::receiver_proof_services::ReceiverProofServices> {
        self.inner.receiver_proof_services()
    }

    fn selected_receiver_proof_question(
        &self,
        application: SemanticId,
        transfer: Option<(SemanticId, SemanticId)>,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            brokk_bifrost_semantic::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        >,
    > {
        self.inner.selected_receiver_proof_question(
            self.argument(&application),
            transfer.map(|(receiver, rule)| (self.argument(&receiver), self.argument(&rule))),
            cancellation,
        )
    }

    fn selected_base_receiver_context_question(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<
        Option<
            brokk_bifrost_semantic::analyzer::semantic::read_ledger::SelectedReceiverProofQuestion,
        >,
    > {
        self.inner
            .selected_base_receiver_context_question(self.argument(&reference), cancellation)
    }

    fn deferred_base_receiver_intent(
        &self,
        slot: SemanticId,
        reader: &dyn super::fact_source::DeferredBaseReceiverIntentReader,
        cancellation: &CancellationToken,
    ) -> StoreResult<super::fact_source::DeferredBaseReceiverIntentRead> {
        Ok(self.result(&self.inner.deferred_base_receiver_intent(
            self.argument(&slot),
            &MountedBaseIntentReader {
                reader,
                ordinal: self.ordinal,
            },
            cancellation,
        )?))
    }

    fn conditional_type_seeds(
        &self,
        slots: &[SemanticId],
        reader: &dyn crate::resolution::fact_source::ConditionalOwnerApplicationReader,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<super::ConditionalTypeSeedRead>> {
        Ok(self.results(&self.inner.conditional_type_seeds(
            &self.arguments(slots),
            &MountedConditionalProofReader {
                reader,
                ordinal: self.ordinal,
            },
            cancellation,
        )?))
    }

    fn selected_model_language(
        &self,
        token: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::Language>> {
        self.inner
            .selected_model_language(self.argument(&token), cancellation)
    }
    fn selected_model_projection(
        &self,
        token: SemanticId,
        kind: brokk_bifrost_core::analyzer::resolution_facts::BindingProjectionKind,
        receivers: &[crate::resolution::ResolutionSlotValue],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<(Vec<super::ResolutionSlotValue>, super::ResolutionCompletion)>> {
        Ok(self
            .inner
            .selected_model_projection(
                self.argument(&token),
                kind,
                &self.arguments(receivers),
                cancellation,
            )?
            .map(|(values, completion)| (self.results(&values), self.result(&completion))))
    }
    fn qualified_member_registrations(
        &self,
    ) -> &'static [super::fact_source::QualifiedMemberRegistration] {
        self.inner.qualified_member_registrations()
    }

    fn implicit_appended_base(
        &self,
        owner: SemanticId,
        written_targets: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::fact_source::ImplicitAppendedBase>> {
        Ok(self
            .inner
            .implicit_appended_base(
                self.argument(&owner),
                &self.arguments(written_targets),
                cancellation,
            )?
            .map(|inputs| self.result(&inputs)))
    }

    fn implicit_base_inputs(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::fact_source::ImplicitBaseInputs>> {
        Ok(self
            .inner
            .implicit_base_inputs(self.argument(&owner), cancellation)?
            .map(|inputs| self.result(&inputs)))
    }

    fn classify_rust_unseeded_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::model::RustUnseededReferenceClassification>> {
        self.inner
            .classify_rust_unseeded_reference(self.argument(&reference), cancellation)
    }

    fn intrinsic_member_inventory(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::universe::IntrinsicMemberInventory>> {
        self.inner
            .intrinsic_member_inventory(self.argument(&owner), cancellation)
    }

    fn jvm_intrinsic_owner_is_unshadowed(
        &self,
        owner_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<bool> {
        self.inner
            .jvm_intrinsic_owner_is_unshadowed(owner_fqn, cancellation)
    }

    fn selected_jvm_declaration_owner(
        &self,
        owner_fqn: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<super::ExternalOwnerIdentity>>> {
        self.inner
            .selected_jvm_declaration_owner(owner_fqn, cancellation)
    }

    fn generated_item_binding_scope(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<brokk_bifrost_core::analyzer::language_knowledge::GeneratedItemBindingScope>
    {
        self.inner
            .generated_item_binding_scope(self.argument(&reference), cancellation)
    }

    fn generated_item_dischargeable_reasons(
        &self,
        reference: SemanticId,
        reasons: &[SemanticId],
        targets: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<std::collections::BTreeSet<SemanticId>>> {
        let reasons = self.arguments(reasons);
        let targets = self.arguments(targets);
        Ok(self
            .inner
            .generated_item_dischargeable_reasons(
                self.argument(&reference),
                &reasons,
                &targets,
                cancellation,
            )?
            .map(|discharged| {
                discharged
                    .into_iter()
                    .map(|reason| self.result(&reason))
                    .collect()
            }))
    }

    fn named_argument_label_for_reference(
        &self,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<super::fact_source::NamedArgumentLabelRead> {
        Ok(
            match self
                .inner
                .named_argument_label_for_reference(self.argument(&reference), cancellation)?
            {
                super::fact_source::NamedArgumentLabelRead::Found(mut label) => {
                    label.call = self.result(&label.call);
                    label.callee_reference = label
                        .callee_reference
                        .map(|reference| self.result(&reference));
                    super::fact_source::NamedArgumentLabelRead::Found(label)
                }
                other => other,
            },
        )
    }

    fn callable_parameter_for_label(
        &self,
        callable: SemanticId,
        label: &str,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<SemanticId>> {
        Ok(self
            .inner
            .callable_parameter_for_label(self.argument(&callable), label, cancellation)?
            .map(|parameter| self.result(&parameter)))
    }

    fn external_receiver_argument_reasons(
        &self,
        definitions: &[SemanticId],
        reasons: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        Ok(self
            .inner
            .external_receiver_argument_reasons(
                &self.arguments(definitions),
                &self.arguments(reasons),
                cancellation,
            )?
            .map(|rows| {
                rows.into_iter()
                    .map(|reason| self.result(&reason))
                    .collect()
            }))
    }

    fn external_argument_proof_reasons(
        &self,
        definitions: &[SemanticId],
        reasons: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        Ok(self
            .inner
            .external_argument_proof_reasons(
                &self.arguments(definitions),
                &self.arguments(reasons),
                cancellation,
            )?
            .map(|rows| {
                rows.into_iter()
                    .map(|reason| self.result(&reason))
                    .collect()
            }))
    }

    fn external_callable_result_type_identities(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, SemanticId)>>> {
        let arguments = self.arguments(definitions);
        Ok(self
            .inner
            .external_callable_result_type_identities(&arguments, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|(definition, identity)| {
                        (self.result(&definition), self.result(&identity))
                    })
                    .collect()
            }))
    }

    fn qualify_selection_path(
        &self,
        reference: SemanticId,
        path: &mut PartialPath,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<bool>> {
        let mut inner = self.argument(path);
        let result = self.inner.qualify_selection_path(
            self.argument(&reference),
            &mut inner,
            cancellation,
        )?;
        *path = self.result(&inner);
        Ok(result)
    }

    fn rust_crate_access(
        &self,
        crate_key: [u8; 32],
        base_blobs: &[(BindingFragmentId, i64)],
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> StoreResult<Option<DeclarationAccessDecision>> {
        let arguments = self.rust_crate_access_arguments(base_blobs, reference, definition);
        self.inner.rust_crate_access(
            crate_key,
            &arguments.base_blobs,
            arguments.reference.as_ref(),
            arguments.definition.as_ref(),
        )
    }

    fn rust_crate_set_access(
        &self,
        crate_key: [u8; 32],
        base_blobs: &[(BindingFragmentId, i64)],
        reference: Option<&SelectedTypedRow<LoweredRustReferenceContext>>,
        definition: Option<&SelectedTypedRow<LoweredRustDeclarationAuthority>>,
    ) -> StoreResult<Option<DeclarationAccessDecision>> {
        let arguments = self.rust_crate_access_arguments(base_blobs, reference, definition);
        self.inner.rust_crate_set_access(
            crate_key,
            &arguments.base_blobs,
            arguments.reference.as_ref(),
            arguments.definition.as_ref(),
        )
    }

    spliced_batch!(rust_module_definitions(definitions: &[SemanticId]) -> Vec<SemanticId>);
    spliced_batch!(namespace_definitions(definitions: &[SemanticId]) -> Vec<SemanticId>);
    spliced_batch!(module_definitions(definitions: &[SemanticId]) -> Vec<SemanticId>);

    fn rust_receiver_impl_targets(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Vec<SemanticId>> {
        self.inner
            .rust_receiver_impl_targets(self.argument(&owner), cancellation)
            .map(|targets| self.results(&targets))
    }

    fn rust_implemented_traits_nameable_at(
        &self,
        owner: SemanticId,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<RustImplementedTraits> {
        Ok(
            self.splice_rust_implemented_traits(self.inner.rust_implemented_traits_nameable_at(
                self.argument(&owner),
                self.argument(&reference),
                cancellation,
            )?),
        )
    }

    /// Whether the reference can name this specific Rust trait, independent of its implementor.
    fn rust_trait_nameable_at(
        &self,
        owner: SemanticId,
        reference: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<RustImplementedTraits> {
        Ok(
            self.splice_rust_implemented_traits(self.inner.rust_trait_nameable_at(
                self.argument(&owner),
                self.argument(&reference),
                cancellation,
            )?),
        )
    }

    fn rust_builtin_derive_member(
        &self,
        owner: SemanticId,
        lookup: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<super::RustBuiltinDeriveMember> {
        self.inner.rust_builtin_derive_member(
            self.argument(&owner),
            self.argument(&lookup),
            cancellation,
        )
    }

    fn rust_impl_item_traits(
        &self,
        member: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<RustImplementedTraits> {
        Ok(self.splice_rust_implemented_traits(
            self.inner
                .rust_impl_item_traits(self.argument(&member), cancellation)?,
        ))
    }

    fn lookup_namespace(
        &self,
        lookup: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace>>
    {
        self.inner
            .lookup_namespace(self.argument(&lookup), cancellation)
    }

    fn selection_has_java_semantics(&self) -> bool {
        self.inner.selection_has_java_semantics()
    }

    fn selection_has_jvm_semantics(&self) -> bool {
        self.inner.selection_has_jvm_semantics()
    }

    fn fragment_call_target_precedence(
        &self,
        fragment: BindingFragmentId,
        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace,
        ordinal: u32,
    ) -> StoreResult<u32> {
        self.inner
            .fragment_call_target_precedence(fragment, namespace, ordinal)
    }

    fn fragment_language(
        &self,
        fragment: BindingFragmentId,
    ) -> StoreResult<brokk_bifrost_core::analyzer::Language> {
        self.inner.fragment_language(fragment)
    }

    fn fragment_type_qualifiers_search_companion_members(
        &self,
        fragment: BindingFragmentId,
    ) -> StoreResult<bool> {
        self.inner
            .fragment_type_qualifiers_search_companion_members(fragment)
    }

    fn intrinsic_reverse_index_uses_shared_type_names(&self) -> bool {
        self.inner.intrinsic_reverse_index_uses_shared_type_names()
    }

    fn java_access_endpoints(
        &self,
        semantics: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::JavaAccessEndpoint>>> {
        let semantics = self.arguments(semantics);
        Ok(self
            .inner
            .java_access_endpoints(&semantics, cancellation)?
            .map(|mut rows| {
                for row in &mut rows {
                    row.semantic = self.result(&row.semantic);
                    row.outermost_type = row.outermost_type.map(|owner| self.result(&owner));
                }
                rows
            }))
    }

    fn jvm_access_endpoints(
        &self,
        semantics: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::JvmAccessEndpoint>>> {
        let semantics = self.arguments(semantics);
        Ok(self
            .inner
            .jvm_access_endpoints(&semantics, cancellation)?
            .map(|mut rows| {
                for row in &mut rows {
                    row.semantic = self.result(&row.semantic);
                    row.enclosing_templates = row
                        .enclosing_templates
                        .iter()
                        .map(|owner| self.result(owner))
                        .collect();
                    row.enclosing_template_heads = row
                        .enclosing_template_heads
                        .iter()
                        .map(|head| head.map(|node| self.result(&node)))
                        .collect();
                    row.outermost_type = row.outermost_type.map(|owner| self.result(&owner));
                }
                rows
            }))
    }

    fn go_callable_lookups(
        &self,
        lookups: &[(BindingFragmentId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, SemanticId)>>> {
        let lookups = lookups
            .iter()
            .map(|(fragment, lookup)| (self.argument(fragment), self.argument(lookup)))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .go_callable_lookups(&lookups, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|(lookup, callable)| (self.result(&lookup), self.result(&callable)))
                    .collect()
            }))
    }

    fn invocation_roles_for_references(
        &self,
        references: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::SelectedInvocationRole>>> {
        let references = self.arguments(references);
        Ok(self
            .inner
            .invocation_roles_for_references(&references, cancellation)?
            .map(|mut rows| {
                for row in &mut rows {
                    row.reference = self.result(&row.reference);
                }
                rows
            }))
    }

    fn lookups_outside_implicit_root(
        &self,
        lookups: &[(BindingFragmentId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let lookups = lookups
            .iter()
            .map(|(fragment, lookup)| (self.argument(fragment), self.argument(lookup)))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .lookups_outside_implicit_root(&lookups, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|lookup| self.result(&lookup))
                    .collect()
            }))
    }

    fn generic_parameter_declarations(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let definitions = self.arguments(definitions);
        Ok(self
            .inner
            .generic_parameter_declarations(&definitions, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|identity| self.result(&identity))
                    .collect()
            }))
    }

    fn deferred_participation_uses_receiver(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
    ) -> bool {
        self.inner.deferred_participation_uses_receiver(language)
    }

    fn deferred_member_participation(
        &self,
        definitions: &[SemanticId],
        receivers: Option<&[super::fact_source::DeferredMemberReceiverType]>,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<bool>>> {
        let receivers = receivers.map(|receivers| {
            receivers
                .iter()
                .map(|receiver| super::fact_source::DeferredMemberReceiverType {
                    identity: self.argument(&receiver.identity),
                    intrinsic_kind: receiver.intrinsic_kind,
                })
                .collect::<Vec<_>>()
        });
        self.inner.deferred_member_participation(
            &self.arguments(definitions),
            receivers.as_deref(),
            cancellation,
        )
    }

    fn go_package_member_sources(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<Option<Vec<SemanticId>>>>> {
        Ok(self
            .inner
            .go_package_member_sources(&self.arguments(definitions), cancellation)?
            .map(|packages| {
                packages
                    .into_iter()
                    .map(|sources| {
                        sources.map(|sources| {
                            sources
                                .into_iter()
                                .map(|source| self.result(&source))
                                .collect()
                        })
                    })
                    .collect()
            }))
    }

    fn go_declaring_packages(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::go_external_authority::GoDeclaringPackage>>> {
        self.inner
            .go_declaring_packages(&self.arguments(definitions), cancellation)
    }

    fn go_source_placement_proofs(
        &self,
        sources: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<bool>>> {
        self.inner
            .go_source_placement_proofs(&self.arguments(sources), cancellation)
    }

    fn deferred_member_owner_proofs(
        &self,
        owners: &[SemanticId],
        candidates: &[(SemanticId, SemanticId)],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::DeferredMemberOwnerProof>>> {
        let owners = self.arguments(owners);
        let candidates = candidates
            .iter()
            .map(|(definition, frontier)| (self.argument(definition), self.argument(frontier)))
            .collect::<Vec<_>>();
        self.inner
            .deferred_member_owner_proofs(&owners, &candidates, cancellation)
    }

    fn unindexed_model_callable_result(
        &self,
        frontier: &super::UnindexedExternalFrontier,
        cancellation: &CancellationToken,
        session: Option<
            &brokk_bifrost_core::analyzer::usages::resolution_session::ResolutionSession,
        >,
    ) -> StoreResult<Option<Option<super::fact_source::ModelCallableResultDeclaration>>> {
        let mut frontier = frontier.clone();
        frontier.member = frontier
            .member
            .map(|(fragment, lookup)| (self.argument(&fragment), self.argument(&lookup)));
        self.inner
            .unindexed_model_callable_result(&frontier, cancellation, session)
    }

    fn model_member_callable_result(
        &self,
        member: &brokk_bifrost_semantic_model::analyzer::semantic_model::overlay::ModelSymbolRef,
        owner_language: super::ExternalOwnerLanguage,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<super::fact_source::ModelCallableResultDeclaration>>> {
        self.inner
            .model_member_callable_result(member, owner_language, cancellation)
    }

    fn go_model_owner_declarations(
        &self,
        definition: SemanticId,
        owner: &super::ExternalOwnerIdentity,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Option<super::fact_source::GoModelOwnerDeclarations>>> {
        // Model coordinates and their type slots are shared-name identities;
        // they never enter the mounted source-identity translation.
        assert!(
            definition.shared_name_id().is_some(),
            "a model owner is request-local"
        );
        self.inner
            .go_model_owner_declarations(definition, owner, cancellation)
    }

    fn go_member_declarations(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::GoMemberDeclaration>>> {
        let definitions = self.arguments(definitions);
        Ok(self
            .inner
            .go_member_declarations(&definitions, cancellation)?
            .map(|mut rows| {
                for row in &mut rows {
                    row.definition = self.result(&row.definition);
                    if let super::fact_source::GoMemberDeclarationKind::Struct { fields } =
                        &mut row.kind
                    {
                        for field in fields {
                            field.callable_lookup = self.result(&field.callable_lookup);
                            field.field = field.field.map(|id| self.result(&id));
                            field.value_type = field.value_type.map(|id| self.result(&id));
                        }
                    }
                }
                rows
            }))
    }

    fn hierarchy_terminal_nodes(
        &self,
        gaps: &[SelectedGapReasonProvenance],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, BindingNodeId)>>> {
        let gaps = gaps
            .iter()
            .map(|gap| self.argument(gap))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .hierarchy_terminal_nodes(&gaps, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|(reason, node)| (self.result(&reason), self.result(&node)))
                    .collect()
            }))
    }

    fn admitted_owner_language(
        &self,
        owner: SemanticId,
    ) -> Option<brokk_bifrost_core::analyzer::Language> {
        self.inner.admitted_owner_language(self.argument(&owner))
    }

    fn implicit_root_rules_for_language(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
    ) -> Option<&'static brokk_bifrost_core::analyzer::capabilities::ImplicitInterfaceMembers> {
        self.inner.implicit_root_rules_for_language(language)
    }

    fn selected_implicit_root_input(
        &self,
        owner: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::SelectedImplicitRootInput>> {
        use super::SelectedImplicitRootInput as Input;
        Ok(self
            .inner
            .selected_implicit_root_input(self.argument(&owner), cancellation)?
            .map(|input| match input {
                Input::NotProvided => Input::NotProvided,
                Input::Open(completion) => Input::Open(self.result(&completion)),
                Input::Source(mut root) => {
                    root.context_completion = self.result(&root.context_completion);
                    root.reference = self.result(&root.reference);
                    root.frontier = self.result(&root.frontier);
                    Input::Source(root)
                }
            }))
    }

    fn declaration_method_attributes(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, super::SelectedDeclarationMethodAttributes)>>> {
        let definitions = definitions
            .iter()
            .map(|definition| self.argument(definition))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .declaration_method_attributes(&definitions, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|(definition, attributes)| (self.result(&definition), attributes))
                    .collect()
            }))
    }

    fn declaration_class_like_metadata(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::SelectedDeclarationClassLikeMetadata>>> {
        let definitions = definitions
            .iter()
            .map(|definition| self.argument(definition))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .declaration_class_like_metadata(&definitions, cancellation)?
            .map(|rows| self.results(&rows)))
    }

    fn requires_selected_nominal_parent_kind(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
    ) -> bool {
        self.inner.requires_selected_nominal_parent_kind(language)
    }

    fn supertype_kind_evidence(
        &self,
        language: brokk_bifrost_core::analyzer::Language,
        stored: Option<brokk_bifrost_core::analyzer::resolution_facts::ResolutionSupertypeKind>,
        targets: &[SemanticId],
        completion: &ResolutionCompletion,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<super::SupertypeKindEvidence>> {
        let targets = targets
            .iter()
            .map(|target| self.argument(target))
            .collect::<Vec<_>>();
        self.inner
            .supertype_kind_evidence(language, stored, &targets, completion, cancellation)
    }

    fn nominal_parent_target_kinds(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<(SemanticId, super::NominalParentTargetKind)>>> {
        let definitions = definitions
            .iter()
            .map(|definition| self.argument(definition))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .nominal_parent_target_kinds(&definitions, cancellation)?
            .map(|rows| {
                rows.into_iter()
                    .map(|(definition, kind)| (self.result(&definition), kind))
                    .collect()
            }))
    }

    fn java_inheritance_declarations(
        &self,
        definitions: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<super::fact_source::JavaInheritanceDeclaration>>> {
        let definitions = self.arguments(definitions);
        Ok(self
            .inner
            .java_inheritance_declarations(&definitions, cancellation)?
            .map(|mut rows| {
                for row in &mut rows {
                    row.definition = self.result(&row.definition);
                }
                rows
            }))
    }

    fn rust_supertrait_owners(
        &self,
        owners: &[SemanticId],
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        let owners = owners
            .iter()
            .map(|owner| self.argument(owner))
            .collect::<Vec<_>>();
        Ok(self
            .inner
            .rust_supertrait_owners(&owners, cancellation)?
            .map(|owners| self.results(&owners)))
    }

    fn rust_external_type_identities(
        &self,
        boundary: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<SemanticId>>> {
        Ok(self
            .inner
            .rust_external_type_identities(self.argument(&boundary), cancellation)?
            .map(|items| self.results(&items)))
    }

    fn rust_external_type_import_path(
        &self,
        boundary: SemanticId,
        cancellation: &CancellationToken,
    ) -> StoreResult<Option<Vec<String>>> {
        self.inner
            .rust_external_type_import_path(self.argument(&boundary), cancellation)
    }

    fn visit_selected_fragment_pages(
        &self,
        cancellation: &CancellationToken,
        visitor: &mut FactPageVisitor<'_, BindingFragmentId>,
    ) -> StoreResult<FactReadOutcome> {
        let maximum_rows = visitor.maximum_rows();
        let mut splicing = |page: &[BindingFragmentId]| visitor.visit_page(&self.results(page));
        let mut inner = TypedFactPageVisitor::with_maximum_rows(&mut splicing, maximum_rows);
        let outcome = self
            .inner
            .visit_selected_fragment_pages(cancellation, &mut inner)?;
        Ok(self.result(&outcome))
    }

    fn read_selected_reverse_inventory_completion(
        &self,
        cancellation: &CancellationToken,
    ) -> StoreResult<TypedFactReadOutcome> {
        let outcome = self
            .inner
            .read_selected_reverse_inventory_completion(cancellation)?;
        Ok(self.result(&outcome))
    }

    spliced_typed_pages!(
        visit_rust_reference_context_pages,
        SemanticId,
        SelectedTypedRow<LoweredRustReferenceContext>
    );
    spliced_typed_pages!(
        visit_rust_declaration_authority_pages,
        SemanticId,
        SelectedTypedRow<LoweredRustDeclarationAuthority>
    );
    spliced_typed_pages!(
        visit_rust_reason_owners,
        SemanticId,
        (SemanticId, SemanticId)
    );
    spliced_typed_pages!(
        visit_typed_frontier_pages,
        SemanticId,
        SelectedTypedRow<LoweredTypedFrontier>
    );
    spliced_typed_pages!(
        visit_type_identity_observation_pages_for_references,
        SemanticId,
        SelectedTypedRow<LoweredTypedFrontier>
    );
    spliced_typed_pages!(
        visit_type_frontier_completion_pages,
        SemanticId,
        SelectedTypeFrontierCompletion
    );
    spliced_typed_pages!(
        visit_type_transfer_pages_from_sources,
        SemanticId,
        SelectedTypedRow<LoweredTypeTransfer>
    );
    spliced_typed_pages!(
        visit_type_transfer_pages_to_targets,
        SemanticId,
        SelectedTypedRow<LoweredTypeTransfer>
    );
    spliced_typed_pages!(
        visit_type_production_pages_for_outputs,
        SemanticId,
        SelectedTypedRow<LoweredTypeProduction>
    );
    spliced_typed_pages!(
        visit_binary_operation_pages_for_outputs,
        SemanticId,
        SelectedTypedRow<LoweredBinaryOperation>
    );
    spliced_typed_pages!(
        visit_type_component_pages_for_containers,
        SemanticId,
        SelectedTypedRow<LoweredTypeComponent>
    );
    spliced_typed_pages!(
        visit_declared_type_argument_pages_for_owners,
        SemanticId,
        SelectedTypedRow<LoweredDeclaredTypeArgument>
    );
    spliced_typed_pages!(
        visit_type_argument_pages_for_applications,
        SemanticId,
        SelectedTypedRow<LoweredTypeArgument>
    );
    spliced_typed_pages!(
        visit_generic_type_alias_parameter_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredGenericTypeAliasParameter>
    );
    spliced_typed_pages!(
        visit_generic_formal_pages_for_owners,
        SemanticId,
        SelectedTypedRow<LoweredGenericFormal>
    );

    spliced_typed_pages!(
        visit_generic_formal_default_pages_for_owners,
        SemanticId,
        SelectedTypedRow<LoweredGenericFormalDefault>
    );
    spliced_typed_pages!(
        visit_underlying_type_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredUnderlyingType>
    );
    spliced_typed_pages!(
        visit_intrinsic_seed_pages_for_slots,
        SemanticId,
        SelectedTypedRow<LoweredIntrinsicSeed>
    );
    spliced_typed_pages!(
        visit_intrinsic_seed_pages_for_type_identities,
        SemanticId,
        SelectedTypedRow<LoweredIntrinsicSeed>
    );
    spliced_typed_pages!(
        visit_intrinsic_type_descriptor_pages_for_type_identities,
        SemanticId,
        SelectedTypedRow<LoweredIntrinsicTypeDescriptor>
    );
    spliced_typed_pages!(
        visit_binding_projection_pages_for_references,
        SemanticId,
        SelectedTypedRow<LoweredBindingProjection>
    );
    spliced_typed_pages!(
        visit_binding_projection_pages_for_outputs,
        SemanticId,
        SelectedTypedRow<LoweredBindingProjection>
    );
    spliced_typed_pages!(
        visit_qualified_route_pages_for_references,
        SemanticId,
        SelectedQualifiedRoute
    );
    spliced_typed_pages!(
        visit_qualified_route_pages_for_slot_lookups,
        QualifiedRouteSlotLookup,
        SelectedQualifiedRoute
    );
    spliced_typed_pages!(
        visit_qualified_route_pages_for_qualifier_slots,
        SemanticId,
        SelectedQualifiedRoute
    );
    spliced_typed_pages!(
        visit_qualified_route_pages_for_lookups,
        SemanticId,
        SelectedQualifiedRoute
    );
    spliced_typed_pages!(
        visit_qualified_route_pages_for_gap_reasons,
        SemanticId,
        SelectedQualifiedRoute
    );

    spliced_typed_inventory!(
        visit_qualified_route_inventory_pages,
        SelectedQualifiedRoute
    );

    spliced_typed_pages!(
        visit_declaration_modifier_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<super::fact_source::SelectedDeclarationModifier>
    );
    spliced_typed_pages!(
        visit_declaration_type_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredDeclarationTypeProperty>
    );
    spliced_typed_pages!(
        visit_declaration_type_pages_for_slots,
        SemanticId,
        SelectedTypedRow<LoweredDeclarationTypeProperty>
    );
    spliced_typed_pages!(
        visit_declaration_visibility_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredDeclarationVisibilityProperty>
    );
    spliced_typed_pages!(
        visit_member_scope_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredMemberScopeProperty>
    );
    spliced_typed_pages!(
        visit_jvm_alias_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<JvmAliasProperty>
    );
    spliced_typed_pages!(
        visit_companion_relation_pages_for_enclosing_types,
        SemanticId,
        SelectedTypedRow<CompanionTypeRelation>
    );
    spliced_typed_pages!(
        visit_member_scope_pages_for_heads,
        BindingNodeId,
        SelectedTypedRow<LoweredMemberScopeProperty>
    );
    spliced_typed_pages!(
        visit_member_owner_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredMemberOwnerProperty>
    );
    spliced_typed_pages!(
        visit_member_owner_pages_for_owners,
        SemanticId,
        SelectedTypedRow<LoweredMemberOwnerProperty>
    );
    spliced_typed_pages!(
        visit_deferred_member_owner_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredDeferredMemberOwner>
    );
    spliced_typed_pages!(
        visit_deferred_member_owner_pages_for_lookup_names,
        DeferredMemberOwnerLookupName,
        SelectedTypedRow<LoweredDeferredMemberOwner>
    );
    spliced_typed_pages!(
        visit_construction_requirement_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredConstructionRequirementProperty>
    );
    spliced_typed_pages!(
        visit_supertype_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredSupertypeProperty>
    );
    spliced_typed_pages!(
        visit_supertype_pages_for_references,
        SemanticId,
        SelectedTypedRow<LoweredSupertypeProperty>
    );
    spliced_typed_pages!(
        visit_supertype_pages_for_frontiers,
        SemanticId,
        SelectedTypedRow<LoweredSupertypeProperty>
    );
    spliced_typed_pages!(
        visit_definition_property_gap_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredDefinitionPropertyGap>
    );
    spliced_typed_pages!(
        visit_definition_property_gap_pages_for_reasons,
        SemanticId,
        SelectedTypedRow<LoweredDefinitionPropertyGap>
    );
    spliced_typed_pages!(
        visit_call_applicability_pages_for_callee_references,
        SemanticId,
        SelectedTypedRow<LoweredCallApplicabilityObligation>
    );
    spliced_typed_pages!(
        visit_call_applicability_pages_for_gap_reasons,
        SemanticId,
        SelectedTypedRow<LoweredCallApplicabilityObligation>
    );
    spliced_typed_pages!(
        visit_callable_signature_pages_for_definitions,
        SemanticId,
        SelectedTypedRow<LoweredCallableSignatureProperty>
    );
    spliced_typed_pages!(
        visit_gap_reason_provenance_pages_for_reasons,
        SemanticId,
        SelectedGapReasonProvenance
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn base_intent_callback_splices_candidates_and_open_evidence() {
        use super::super::fact_source::{
            DeferredBaseReceiverCandidate, DeferredBaseReceiverCandidatesRead,
            DeferredBaseReceiverIntentRead, DeferredBaseReceiverIntentReader,
            TypedFactInventoryEvidence,
        };
        struct EngineReader;
        impl DeferredBaseReceiverIntentReader for EngineReader {
            fn candidates(
                &self,
                slot: SemanticId,
                _: &CancellationToken,
            ) -> StoreResult<DeferredBaseReceiverCandidatesRead> {
                assert_eq!(slot, SemanticId::local(7, 11));
                Ok(DeferredBaseReceiverCandidatesRead {
                    candidates: vec![DeferredBaseReceiverCandidate {
                        receiver_slot: slot, source_reference: SemanticId::local(7, 12),
                        namespace: brokk_bifrost_core::analyzer::resolution_facts::ResolutionNamespace::Value,
                        metadata: None,
                    }],
                    outcome: TypedFactReadOutcome::exhausted(ResolutionCompletion::incomplete([
                        ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(7, 13)),
                    ])).with_inventory_evidence(TypedFactInventoryEvidence::Established(ResolutionCompletion::Complete)),
                })
            }
        }
        let read = MountedBaseIntentReader {
            reader: &EngineReader,
            ordinal: 7,
        }
        .candidates(
            SemanticId::local(UNMOUNTED_ORDINAL, 11),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(
            read.candidates[0].source_reference,
            SemanticId::local(UNMOUNTED_ORDINAL, 12)
        );
        assert_eq!(
            read.candidates[0].receiver_slot,
            SemanticId::local(UNMOUNTED_ORDINAL, 11)
        );
        let open = read.unique_intent(SemanticId::local(UNMOUNTED_ORDINAL, 11), |_| true);
        let DeferredBaseReceiverIntentRead::Open { slot, completion } =
            out_of_interior(&open, SelectedResolutionMountOrdinal::new(7))
        else {
            panic!("missing metadata is open")
        };
        assert_eq!(slot, SemanticId::local(7, 11));
        assert_eq!(
            completion,
            ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(7, 11)),
                ResolutionIncompleteReason::UnsupportedSemantic(SemanticId::local(7, 13)),
            ])
        );
        let intent = DeferredBaseReceiverIntentRead::Intent {
            receiver_slot: slot,
            source_reference: SemanticId::local(7, 12),
        };
        let interior = into_interior(&intent, SelectedResolutionMountOrdinal::new(7));
        assert_eq!(
            out_of_interior(&interior, SelectedResolutionMountOrdinal::new(7)),
            intent
        );
    }

    #[test]
    fn deferred_base_request_splices_all_runtime_identities() {
        let reason = SemanticId::local(7, 19);
        let request = super::super::receiver_dto::DeferredBaseReceiverRequest {
            receiver_slot: SemanticId::local(7, 11),
            source_reference: SemanticId::local(7, 12),
            owner: SemanticId::local(7, 13),
            owner_application: SemanticId::local(7, 14),
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(reason),
            ]),
            provisional_reasons: [reason].into_iter().collect(),
        };
        let interior = into_interior(&request, SelectedResolutionMountOrdinal::new(7));
        assert_eq!(
            interior.receiver_slot,
            SemanticId::local(UNMOUNTED_ORDINAL, 11)
        );
        assert_eq!(
            interior.source_reference,
            SemanticId::local(UNMOUNTED_ORDINAL, 12)
        );
        assert_eq!(interior.owner, SemanticId::local(UNMOUNTED_ORDINAL, 13));
        assert_eq!(
            interior.owner_application,
            SemanticId::local(UNMOUNTED_ORDINAL, 14)
        );
        assert_eq!(
            interior.provisional_reasons,
            [SemanticId::local(UNMOUNTED_ORDINAL, 19)]
                .into_iter()
                .collect()
        );
        let remounted = out_of_interior(&interior, SelectedResolutionMountOrdinal::new(7));
        assert_eq!(remounted.receiver_slot, request.receiver_slot);
        assert_eq!(remounted.source_reference, request.source_reference);
        assert_eq!(remounted.owner, request.owner);
        assert_eq!(remounted.owner_application, request.owner_application);
        assert_eq!(remounted.completion, request.completion);
        assert_eq!(remounted.provisional_reasons, request.provisional_reasons);
    }

    #[test]
    #[hardwon(
        "#7314: mounted conditional proof callback crossed engine and interior identity spaces"
    )]
    fn conditional_proof_callback_translates_both_directions() {
        use super::super::fact_source::{
            ConditionalOwnerApplication, ConditionalOwnerApplicationInputs,
            ConditionalOwnerApplicationReader, OwnerStaticAuthority,
        };
        struct EngineReader {
            application_slot: std::cell::Cell<Option<SemanticId>>,
            static_owner: std::cell::Cell<Option<SemanticId>>,
            static_cancelled: std::cell::Cell<bool>,
        }
        impl ConditionalOwnerApplicationReader for EngineReader {
            fn owner_application(
                &self,
                slot: SemanticId,
                _: &CancellationToken,
            ) -> StoreResult<super::super::fact_source::ReceiptUse<ConditionalOwnerApplicationInputs>>
            {
                self.application_slot.set(Some(slot));
                Ok(super::super::fact_source::ReceiptUse {
                    receipt: super::super::fact_source::SelectedReceiverProofReceipt::Unretained,
                    usable_receipt: None,
                    observation: ConditionalOwnerApplicationInputs {
                        outcome: TypedFactReadOutcome::exhausted(ResolutionCompletion::incomplete(
                            [ResolutionIncompleteReason::UnsupportedSemantic(
                                SemanticId::local(19, 31),
                            )],
                        )),
                        application: Some(ConditionalOwnerApplication {
                            owner: SemanticId::local(19, 17),
                            partial: Some(false),
                            complete_positions: true,
                        }),
                        unsupported_implicit_receiver: true,
                        ambiguous_application: true,
                    },
                })
            }

            fn owner_static_authority(
                &self,
                owner: SemanticId,
                cancellation: &CancellationToken,
            ) -> StoreResult<OwnerStaticAuthority> {
                self.static_owner.set(Some(owner));
                self.static_cancelled.set(cancellation.is_cancelled());
                Ok(if cancellation.is_cancelled() {
                    OwnerStaticAuthority::Unknown
                } else {
                    OwnerStaticAuthority::KnownNonStatic
                })
            }
        }
        let outer = EngineReader {
            application_slot: std::cell::Cell::new(None),
            static_owner: std::cell::Cell::new(None),
            static_cancelled: std::cell::Cell::new(false),
        };
        let bridge = MountedConditionalProofReader {
            reader: &outer,
            ordinal: 19,
        };
        let answer = bridge
            .owner_application(
                SemanticId::local(UNMOUNTED_ORDINAL, 7),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(outer.application_slot.get(), Some(SemanticId::local(19, 7)));
        assert!(answer.usable_receipt.is_none());
        let answer = answer.observation;
        let owner = answer.application.unwrap();
        assert_eq!(owner.owner, SemanticId::local(UNMOUNTED_ORDINAL, 17));
        assert_eq!(owner.partial, Some(false));
        assert!(owner.complete_positions);
        assert!(answer.outcome.is_exhausted());
        assert_eq!(
            answer.outcome.evidence(),
            &ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::local(UNMOUNTED_ORDINAL, 31)
            ),])
        );
        assert!(answer.unsupported_implicit_receiver);
        assert!(answer.ambiguous_application);

        let owner_answer = bridge
            .owner_static_authority(
                SemanticId::local(UNMOUNTED_ORDINAL, 29),
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(owner_answer, OwnerStaticAuthority::KnownNonStatic);
        assert_eq!(outer.static_owner.get(), Some(SemanticId::local(19, 29)));

        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            bridge
                .owner_static_authority(SemanticId::local(UNMOUNTED_ORDINAL, 29), &cancelled)
                .unwrap(),
            OwnerStaticAuthority::Unknown
        );
        assert!(outer.static_cancelled.get());
    }

    /// Method names declared at the top level of one trait body.
    ///
    /// The decorator must forward all sixty-four. A required method that is not
    /// forwarded fails to compile; a *defaulted* one does not, and its default
    /// body would then run on the decorator, read the inner source through the
    /// decorator's own spliced methods and splice one value twice. This reads
    /// the traits' own source so that case fails a test instead.
    fn declared_methods(source: &str, name: &str) -> Vec<String> {
        let header = format!("pub trait {name} {{");
        let start = source
            .find(&header)
            .unwrap_or_else(|| panic!("trait {name} not found in its own source"))
            + header.len();
        let mut methods = Vec::new();
        let mut ended = false;
        for line in source[start..].lines() {
            if line == "}" {
                ended = true;
                break;
            }
            if let Some(rest) = line.strip_prefix("    fn ") {
                let end = rest
                    .find(['(', '<'])
                    .expect("a trait method declaration names its parameters");
                methods.push(rest[..end].to_string());
            }
        }
        assert!(ended, "trait {name} body is unterminated");
        methods
    }

    /// Method names this module writes an arm for, whether by hand or through
    /// one of its macros.
    fn forwarded_methods(source: &str) -> Vec<String> {
        // A macro invocation names its method on the line after the macro as
        // often as on the same one, so the scan carries the macro's opening
        // line over to the next.
        let mut names = Vec::new();
        let mut expecting = false;
        for line in source.lines() {
            let line = line.trim();
            if expecting {
                expecting = false;
                let end = line
                    .find(['(', '<', ',', ' ', ')', ';'])
                    .unwrap_or(line.len());
                let name = line[..end].to_string();
                if !name.is_empty() {
                    names.push(name);
                }
                continue;
            }
            for prefix in [
                "fn ",
                "spliced_batch!(",
                "spliced_candidate_pages!(",
                "spliced_typed_pages!(",
                "spliced_typed_inventory!(",
            ] {
                let Some(rest) = line.strip_prefix(prefix) else {
                    continue;
                };
                if rest.is_empty() {
                    expecting = true;
                    break;
                }
                let end = rest
                    .find(['(', '<', ',', ' ', ')', ';'])
                    .unwrap_or(rest.len());
                let name = rest[..end].to_string();
                if !name.is_empty() {
                    names.push(name);
                }
                break;
            }
        }
        names
    }

    #[test]
    fn the_decorator_forwards_every_method_of_both_reader_traits() {
        let batch_source = include_str!("batch_contracts.rs");
        let batch = declared_methods(batch_source, "BatchResolutionFragmentSource");
        let batch_crlf = batch_source.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_eq!(
            declared_methods(&batch_crlf, "BatchResolutionFragmentSource"),
            batch
        );
        let typed_source = include_str!("fact_source.rs");
        let typed = declared_methods(typed_source, "SelectedTypedFactSource");
        let typed_crlf = typed_source.replace("\r\n", "\n").replace('\n', "\r\n");
        assert_eq!(
            declared_methods(&typed_crlf, "SelectedTypedFactSource"),
            typed
        );
        // #8834: jvm_selected_root_presence is forwarded with the other seam methods.
        // #5671: forward the root-inventory admission session with the other seam methods.
        // #7708: supports_exact_type_argument_links is forwarded with the other seam methods.
        assert_eq!(batch.len(), 43, "BatchResolutionFragmentSource: {batch:?}");
        // The descriptor-only projection is forwarded independently of the
        // seed reader; the source-derived membership check below proves both.
        // #7619 adds two readers; #5671 adds one; #7654 adds
        // Preserve H receiver/source readers and master hierarchy/operator readers.
        // selected_jvm_declaration_owner; #5658 adds two Python readers; #7314
        // adds deferred and selected base receiver readers; selected access
        // adds its exact reference and declaration source rows.
        // #13081 adds the receiver-participation capability; #12159 adds closure
        // binder and function shape readers; #13601 adds the unseeded Rust root
        // classification; #16663 replaces the generated-items capability with
        // the generated-item scope rule and its discharge read.
        assert_eq!(typed.len(), 138, "SelectedTypedFactSource: {typed:?}");
        // selected_jvm_declaration_owner; #5658 adds two Python readers;
        // #11325 adds rust_builtin_derive_member; #5658 2b.1 adds five
        // hierarchy readers; #12241 adds the operator provider, selected type
        // heads and binary-operation page reader; #12159 adds the conditional
        // nominal-constructor reader; #12070 adds the trailing implicit-base
        // read; #13601 adds the unseeded Rust root classification.
        let forwarded = forwarded_methods(include_str!("mounted.rs"))
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>();
        let missing = batch
            .iter()
            .chain(typed.iter())
            .filter(|name| !forwarded.contains(*name))
            .collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "Mounted does not forward every reader-seam method: {missing:?}"
        );
    }
}

#[cfg(test)]
mod implicit_base_remount_tests {
    use super::super::ResolutionIncompleteReason;
    use super::super::fact_source::{
        ClassCreationKind, ImplicitBaseAuthority, ImplicitBaseInputs, ImplicitRootObject,
        SelectedTypedRowIdentity,
    };
    use super::*;

    #[test]
    fn implicit_base_remount_preserves_root_occurrence_provider_and_reason() {
        let fragment = BindingFragmentId::unmounted();
        let root = SemanticId::local(fragment.ordinal(), 17);
        let occurrence = SemanticId::local(fragment.ordinal(), 23);
        let inputs = ImplicitBaseInputs {
            base_preservation: Some(super::super::BasePreservationGuard {
                references: vec![occurrence],
                terminal: "builtins.type",
                absent_members: &["__new__", "__init__"],
                enclosing_absent_members: &["__call__"],
                completion: ResolutionCompletion::incomplete([
                    ResolutionIncompleteReason::UnsupportedSemantic(occurrence),
                ]),
            }),
            written_inventory_complete: true,
            written_base_count: 0,
            creation: ClassCreationKind::Ordinary,
            root_object: Some(ImplicitRootObject {
                identity: root,
                occurrence,
                authority: ImplicitBaseAuthority::Selected(
                    SelectedTypedRowIdentity::SelectedSource { fragment },
                ),
            }),
            authority: ImplicitBaseAuthority::Selected(SelectedTypedRowIdentity::SelectedSource {
                fragment,
            }),
            completion: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(occurrence),
            ]),
            decorators: ResolutionCompletion::incomplete([
                ResolutionIncompleteReason::UnsupportedSemantic(root),
            ]),
        };
        let mount = SelectedResolutionMountOrdinal::new(19);
        let mounted = out_of_interior(&inputs, mount);
        let guard = mounted.base_preservation.as_ref().unwrap();
        assert_eq!(guard.references, [SemanticId::local(19, 23)]);
        assert_eq!(
            guard.completion,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                SemanticId::local(19, 23)
            )])
        );
        let root = mounted.root_object.as_ref().unwrap();
        assert_eq!(root.identity, SemanticId::local(19, 17));
        assert_eq!(root.occurrence, SemanticId::local(19, 23));
        assert_eq!(
            root.authority,
            ImplicitBaseAuthority::Selected(SelectedTypedRowIdentity::SelectedSource {
                fragment: BindingFragmentId::at_ordinal(19)
            })
        );
        assert_eq!(mounted.authority, root.authority);
        assert_eq!(
            mounted.completion,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                root.occurrence
            )])
        );
        assert_eq!(
            mounted.decorators,
            ResolutionCompletion::incomplete([ResolutionIncompleteReason::UnsupportedSemantic(
                root.identity
            )])
        );
        assert_eq!(into_interior(&mounted, mount), inputs);
        let appended = super::super::fact_source::ImplicitAppendedBase {
            written_objects: super::super::fact_source::ImplicitWrittenBaseObjects::Proven,
            factory_unmodified: Some(true),
            target: Some(SemanticId::local(fragment.ordinal(), 17)),
            suppressing_target: Some(occurrence),
            completion: inputs.completion.clone(),
        };
        let mapped = out_of_interior(&appended, mount);
        assert_eq!(mapped.target, Some(SemanticId::local(19, 17)));
        assert_eq!(mapped.suppressing_target, Some(SemanticId::local(19, 23)));
        assert_eq!(mapped.completion, mounted.completion);
        assert_eq!(into_interior(&mapped, mount), appended);
        let mut intrinsic = inputs;
        intrinsic.authority = ImplicitBaseAuthority::Intrinsic {
            descriptor: occurrence,
        };
        intrinsic.root_object.as_mut().unwrap().authority = ImplicitBaseAuthority::Intrinsic {
            descriptor: SemanticId::local(fragment.ordinal(), 17),
        };
        let mounted = out_of_interior(&intrinsic, mount);
        assert_eq!(
            mounted.authority,
            ImplicitBaseAuthority::Intrinsic {
                descriptor: SemanticId::local(19, 23)
            }
        );
        assert_eq!(into_interior(&mounted, mount), intrinsic);
    }
}
