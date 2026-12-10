//! Integer codes for every enumeration the semantic IR rows carry.
//!
//! A code is the variant's zero-based position in its Rust declaration. A
//! fieldless enum implements [`RowCode`] directly, and its code is the
//! discriminant the language assigns. An enum whose variants carry data gets
//! a fieldless tag enum here, listed in the same declaration order; the
//! encoder takes the tag of a value and the decoder matches on the tag to
//! rebuild the payload from the row's other columns.

use crate::analyzer::semantic::{
    AccessPathTail, AllocationKind, ArgumentDomain, AsyncResumeKind, BackingStoreOffset,
    CallArgumentExpansion, CallContinuationKind, CallInvocationMode, CallTargetDispatch,
    CallableReferenceKind, CallableTarget, CallableTargetResolution, CaptureMode, CaptureSource,
    ConstructionReturn, ControlContinuation, ControlEdgeKind, DeclarationSegmentKind,
    DispatchExtensibility, DropBehavior, EvidenceCompleteness, ExecutionTiming, FormalMultiplicity,
    FormalParameterPassingMode, GuardPredicate, IndexedLocationIdentity, IntegerComparison,
    LifecycleIncompleteReason, MemoryAccessKind, MemoryLocationKind, MemoryValueCopy,
    MoveInvalidation, MoveOutState, PointerAccessKind, PointerAccessWidth, PointerByteOffset,
    PointerIncompleteReason, PointerInvalidationCause, PointerInvalidationTarget,
    PointerOriginKind, PointerRelationStrength, ProcedureCallBoundary, ProcedureInvocationKind,
    ProcedureKind, ProcedureReceiverBinding, ProofStatus, ScopeEndAt, SemanticBudgetDimension,
    SemanticCapability, SemanticEffect, SemanticGapDischarge, SemanticGapKind, SemanticGapSubject,
    SemanticIncompleteReason, SemanticIncompleteSubject, SemanticPlace, SemanticRole,
    SemanticValueKind, SourceMappingKind, SwitchFactKind, SwitchSelectorDomain,
    SynchronizationOperation, SynchronizationPayload, SynchronizationPayloadCopy, TransferKind,
    TransferOperation, ValueFlowKind, ValuePreservation, ValueUseKind,
};

use super::SemanticIrLoweringOutcome;
use crate::analyzer::semantic::cfg::CompletionKind;
use crate::analyzer::semantic::partial_flow::fixpoint::PartialFlowOutcome;
use crate::analyzer::semantic::partial_flow::ports::{HeapSelector, PartialFlowPort};
use crate::analyzer::semantic::{CleanupAnchorPurpose, CleanupOwnerLifecycle};

/// A fieldless enumeration stored as its declaration position.
pub(super) trait RowCode: Copy + PartialEq + std::fmt::Debug + 'static {
    /// Every variant, in declaration order.
    const VARIANTS: &'static [Self];

    fn code(self) -> i64;

    fn try_from_code(code: i64) -> Option<Self> {
        usize::try_from(code)
            .ok()
            .and_then(|index| Self::VARIANTS.get(index))
            .copied()
    }
}

macro_rules! fieldless_codes {
    ($($ty:ident { $($variant:ident),+ $(,)? })+) => {
        $(
            impl RowCode for $ty {
                const VARIANTS: &'static [Self] = &[$($ty::$variant),+];

                fn code(self) -> i64 {
                    // The match keeps the variant list exhaustive; the
                    // discriminant is the declaration position.
                    match self {
                        $($ty::$variant)|+ => self as i64,
                    }
                }
            }
        )+
    };
}

// This enum's newest arm is assigned at the final pre-Ready merge. Decode
// discriminants rather than array offsets so renumbering its one explicit
// discriminant does not depend on the placement of independently added arms.
impl RowCode for SemanticGapDischarge {
    const VARIANTS: &'static [Self] = &[
        Self::None,
        Self::CallResolution,
        Self::RetainedEvaluationOrder,
        Self::RetainedControlTopology,
        Self::CanonicalIndexIdentity,
        Self::ExactFieldLayout,
        Self::RuntimeReadBehavior,
        Self::NonRejoiningExceptionalExit,
        Self::ExitOnlyProcedureCompletion,
        Self::ModeledEffectPartition,
        Self::RebindAtCallOrSuspension,
        Self::InertDropGlue,
        Self::NonRejoiningExceptionalExitAfterInertDrops,
        Self::ResidualConversion,
        Self::ImplicitDropExecution,
        Self::DataDependency,
        Self::CreatingRealizationBindsCaptures,
    ];

    fn code(self) -> i64 {
        match self {
            Self::None
            | Self::CallResolution
            | Self::RetainedEvaluationOrder
            | Self::RetainedControlTopology
            | Self::CanonicalIndexIdentity
            | Self::ExactFieldLayout
            | Self::RuntimeReadBehavior
            | Self::NonRejoiningExceptionalExit
            | Self::ExitOnlyProcedureCompletion
            | Self::ModeledEffectPartition
            | Self::RebindAtCallOrSuspension
            | Self::InertDropGlue
            | Self::NonRejoiningExceptionalExitAfterInertDrops
            | Self::ResidualConversion
            | Self::ImplicitDropExecution
            | Self::DataDependency
            | Self::CreatingRealizationBindsCaptures => self as i64,
        }
    }

    fn try_from_code(code: i64) -> Option<Self> {
        Self::VARIANTS
            .iter()
            .copied()
            .find(|value| value.code() == code)
    }
}

fieldless_codes! {
    CleanupOwnerLifecycle { None, ScopeEnd }
    CleanupAnchorPurpose { Completion, LifetimeEnd, Exit }
    CompletionKind { Normal, Return, Throw, Break, Continue, Yield }
    AccessPathTail { Exact, Summary }
    PartialFlowOutcome { Complete, Truncated, ExceededBudget, Error }
    ProcedureKind {
        Function, Method, Constructor, Initializer, LocalFunction, Lambda, Closure, Accessor,
        Operator,
    }
    ProcedureInvocationKind { Immediate, Deferred, DeferredBody }
    DispatchExtensibility { Open, Closed }
    ProcedureCallBoundary { Direct, Unknown }
    ProcedureReceiverBinding { Instance, Class }
    ConstructionReturn { MayReplaceAllocation, PreservesAllocation }
    FormalParameterPassingMode { PositionalOnly, PositionalOrNamed, NamedOnly }
    CallInvocationMode { Ordinary, Detached }
    CallTargetDispatch { Unspecified, Static, Special, Virtual, Interface }
    ExecutionTiming {
        SameEvaluation, SameInvocation, LaterSameTurn, AfterSuspension, DifferentTask,
        DifferentThread, DeferredCallback, GeneratorResume, CancellationCleanup, Unknown,
    }
    SourceMappingKind { Exact, Enclosing, Synthetic }
    SemanticGapKind { Ambiguous, Unknown, Unsupported, Unproven, ExceededBudget }
    SemanticCapability {
        Procedures, EntryBoundary, NormalExitBoundary, ExceptionalExitBoundary, BasicBlocks,
        ProgramPoints, NormalControlFlow, ExceptionalControlFlow, CleanupControlFlow,
        Assignments, Values, Allocations, LocalFlow, ParameterFlow, ReceiverFlow, ReturnFlow,
        FieldMemory, StaticMemory, IndexMemory, Calls, DynamicDispatch, NormalCallContinuation,
        ExceptionalCallContinuation, Captures, CallableReferences, AsyncSuspendResume,
        GeneratorSuspension, DeferredExecution, ConcurrentSpawn, Synchronization,
        NonLocalControl, ResourceManagement, GuardFacts, SwitchFacts,
    }
    SemanticBudgetDimension {
        SourceBytes, Procedures, Blocks, ProgramPoints, Values, Allocations, CallSites,
        MemoryLocations, Captures, SourceMappings, Evidence, Gaps, Events, ControlEdges,
        NestedEntries, OwnedTextBytes,
    }
    IndexedLocationIdentity { Element, Aggregate }
    MoveInvalidation { Invalidated, Unknown }
    ValuePreservation { Identity, Preserving, Changing }
    ValueUseKind { Dereference, Unbind }
    MemoryAccessKind { Field, Property, Static, Index, Dereference, LexicalCell, Capture }
    SynchronizationOperation { ChannelSend, ChannelReceive, ChannelClose }
    CallContinuationKind { Normal, Exceptional }
    AsyncResumeKind { Normal, Exceptional }
    ControlEdgeKind {
        Normal, ConditionalTrue, ConditionalFalse, SwitchCase, LoopBack, Exceptional, Cleanup,
        AsyncNormal, AsyncExceptional,
    }
    IntegerComparison { LessThan, LessThanOrEqual, GreaterThan, GreaterThanOrEqual }
    SwitchFactKind { Expression, Expressionless, Type }
    SwitchSelectorDomain { Boolean, Open }
    MoveOutState { Uninitialized, PartiallyInitialized, Unknown }
    PointerRelationStrength { Must, May }
    PointerAccessKind { Read, Write, ReadWrite, WriteWithoutDrop }
    PointerInvalidationCause {
        Deallocated, OwnerDropped, OwnershipTransferred, PossibleReallocation, PointeeDropped,
    }
    LifecycleIncompleteReason {
        UnsupportedMacroExpansion, GenericDropObligation, MissingType, PartialMove,
        ManuallyDrop, ForgottenOwner, UnresolvedTraitDispatch, UnsupportedCleanup,
        UnknownPanicStrategy, AsyncCancellationState,
    }
    PointerIncompleteReason {
        RawPointerType, UnsupportedOperation, MissingType, UnknownLayout,
        UnknownAllocationExtent, AmbiguousOrigin, AmbiguousAlias, UnresolvedAllocator,
        ExternalEscape, OffsetOverflow,
    }
    DeclarationSegmentKind {
        File, Namespace, Type, Function, Method, Constructor, Initializer, LocalFunction,
        Lambda, Closure, AnonymousCallable,
    }
    SemanticRole {
        Artifact, Procedure, Block, ProgramPoint, Value, Allocation, CallSite, MemoryLocation,
        Capture, SourceMapping, Evidence, Gap,
    }
}

macro_rules! payload_tags {
    ($($tag:ident for $ty:ident { $($variant:ident),+ $(,)? })+) => {
        $(
            /// The variant of one data-carrying enumeration, in its
            /// declaration order.
            #[derive(Debug, Clone, Copy, PartialEq, Eq)]
            pub(super) enum $tag {
                $($variant),+
            }

            impl $tag {
                pub(super) fn of(value: &$ty) -> Self {
                    match value {
                        $($ty::$variant { .. } => Self::$variant),+
                    }
                }
            }

            impl RowCode for $tag {
                const VARIANTS: &'static [Self] = &[$(Self::$variant),+];

                fn code(self) -> i64 {
                    self as i64
                }
            }
        )+
    };
}

payload_tags! {
    PartialPortTag for PartialFlowPort {
        Receiver, Parameter, NormalReturn, IndexedNormalReturn, ExceptionalReturn, CallReceiver,
        CallArgument, CallResult, CallThrown, Capture, Heap, CaptureOut, CallReceiverSlot,
    }
    HeapSelectorTag for HeapSelector { Field, Property, ConstantIndex, ExactIndex, AnyIndex }
    ValueKindTag for SemanticValueKind {
        Local, Parameter, DefaultArgument, Receiver, Return, Temporary, Address, Null, Boolean,
        UnsignedInteger, SignedInteger, FloatingPoint, Constant, ConstantString, Exception,
        Callable, AwaitResult, LanguageDefined,
    }
    MultiplicityTag for FormalMultiplicity { One, Rest }
    ArgumentDomainTag for ArgumentDomain {
        Positional, Keyword, PositionalOrKeyword, LanguageDefined,
    }
    ExpansionTag for CallArgumentExpansion { Unclassified, Direct, Spread, LastFormal }
    AllocationKindTag for AllocationKind {
        Object, Array, Slice, Callable, ClosureEnvironment, SharedCell, LanguageDefined,
    }
    MemoryLocationKindTag for MemoryLocationKind {
        Field, Property, Static, Index, Dereference, LexicalCell, Capture,
    }
    MemoryValueCopyTag for MemoryValueCopy { Unknown, Value, Reference, BackingStore }
    CaptureModeTag for CaptureMode {
        Value, Move, SharedCell, MutableCell, Receiver, LanguageDefined, Unknown,
    }
    CaptureSourceTag for CaptureSource { Value, Location }
    CallableTargetTag for CallableTarget { Local, Unmaterialized, External, Artifact }
    TargetResolutionTag for CallableTargetResolution {
        Proven, Ambiguous, Unknown, Unsupported, Unproven, ExceededBudget,
    }
    ContinuationTag for ControlContinuation {
        Target, Absent, Unknown, Unsupported, Unproven, ExceededBudget,
    }
    ProofTag for ProofStatus { Proven, Unproven }
    CompletenessTag for EvidenceCompleteness { Complete, Partial }
    // PLACEHOLDER discriminants 9/10: finalize in landing order for #12128.
    GapSubjectTag for SemanticGapSubject {
        Procedure, Point, Value, MemoryLocation, Capture, CallSite, CallContinuation,
        AsyncContinuation, CleanupOwners, FutureConstruction, FutureActivation,
    }
    EffectTag for SemanticEffect {
        Entry, NormalExit, ExceptionalExit, Assignment, AggregateInitializer, ValueFlow,
        ValueUse, Allocation, MemoryLoad, MemoryStore, Synchronization, CallableCreation,
        CallableReference, CaptureBind, Invoke, CallContinuation, ProcedureReturn, Throw,
        AsyncSuspend, AsyncResume, Gap, MemoryInterference,
    }
    ValueFlowKindTag for ValueFlowKind {
        Local, Transfer, BackingStore, IntegerOffset, BackingStoreAlternative, Parameter,
        Receiver, Return, IndexedReturn, ReferenceBoxing, ReferenceUnboxing, LanguageDefined,
        // #9794 remains the existing code; #9925 appends after it.
        ByValueCapture, OwnershipUnknown, AddressOf, MemoryLoad,
    }
    TransferKindTag for TransferKind {
        Copy, AggregateCopy, Move, Conversion, Boxing, Unboxing,
    }
    TransferOperationTag for TransferOperation {
        None, CallSite, CallArgumentConversion, ValueCarrierAdaptation, Unknown,
    }
    BackingStoreOffsetTag for BackingStoreOffset { Zero, Constant, Value }
    CallableReferenceKindTag for CallableReferenceKind {
        Lambda, Function, BoundMethod, UnboundMethod, ModuleQualified, TypeQualifiedMethod,
        StaticMethod, Constructor,
    }
    SynchronizationPayloadTag for SynchronizationPayload { Send, Receive }
    SynchronizationPayloadCopyTag for SynchronizationPayloadCopy {
        Unknown, Reference, BackingStore,
    }
    GuardPredicateTag for GuardPredicate {
        ConstantBoolean, NullComparison, ConstantEquality, OrderedIntegerComparison,
        OrderedFloatComparison, NanComparison, InstanceOf, ExactClass, HasMember, Truthy,
        Opaque, ValueEquality, ValueOrdering,
    }
    PlaceTag for SemanticPlace { LocalBinding, MemoryLocation }
    DropBehaviorTag for DropBehavior { Trivial, Destructor }
    ScopeEndAtTag for ScopeEndAt { Point, Edge }
    PointerOriginKindTag for PointerOriginKind { StackPlace, Allocation }
    PointerByteOffsetTag for PointerByteOffset { Exact, Value, Range, Unknown }
    PointerAccessWidthTag for PointerAccessWidth { Exact, ValueTimes, Unknown }
    PointerInvalidationTargetTag for PointerInvalidationTarget { Pointer, Origin }
    IncompleteSubjectTag for SemanticIncompleteSubject {
        Procedure, Place, Value, PointerOrigin,
    }
    IncompleteReasonTag for SemanticIncompleteReason { Lifecycle, Pointer }
    OutcomeTag for SemanticIrLoweringOutcome {
        Complete, ExceededBudget, Unsupported, Incomplete, Error, Panicked,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use brokk_bifrost_test_macros::hardwon;

    /// Round-trip every variant of one coded enumeration. The decoder is the
    /// only validator of a stored code (#15587 M3b), so the codes after the last
    /// variant must be refused.
    fn assert_codes<T: RowCode>() {
        for (position, variant) in T::VARIANTS.iter().enumerate() {
            let code = variant.code();
            assert_eq!(
                code,
                i64::try_from(position).unwrap(),
                "{variant:?} is listed out of declaration order"
            );
            assert_eq!(T::try_from_code(code), Some(*variant));
        }
        let count = i64::try_from(T::VARIANTS.len()).unwrap();
        assert_eq!(T::try_from_code(count), None);
        assert_eq!(T::try_from_code(-1), None);
    }

    #[test]
    #[hardwon("#13791: new pointer lifecycle codes must remain stable on disk")]
    fn dropped_pointee_codes_are_stable() {
        assert_eq!(PointerAccessKind::WriteWithoutDrop.code(), 3);
        assert_eq!(PointerInvalidationCause::PointeeDropped.code(), 4);
    }

    #[test]
    fn semantic_ir_codes_round_trip() {
        assert_codes::<ProcedureKind>();
        assert_codes::<ProcedureInvocationKind>();
        assert_codes::<DispatchExtensibility>();
        assert_codes::<ProcedureCallBoundary>();
        assert_codes::<ProcedureReceiverBinding>();
        assert_codes::<ConstructionReturn>();
        assert_codes::<FormalParameterPassingMode>();
        assert_codes::<CallInvocationMode>();
        assert_codes::<ExecutionTiming>();
        assert_codes::<SourceMappingKind>();
        assert_codes::<SemanticGapKind>();
        assert_codes::<SemanticCapability>();
        let mut discharge_codes = Vec::new();
        for variant in SemanticGapDischarge::VARIANTS {
            assert_eq!(
                SemanticGapDischarge::try_from_code(variant.code()),
                Some(*variant)
            );
            discharge_codes.push(variant.code());
        }
        discharge_codes.sort_unstable();
        discharge_codes.dedup();
        assert_eq!(discharge_codes.len(), SemanticGapDischarge::VARIANTS.len());
        let maximum_discharge = *discharge_codes.last().unwrap();
        assert_eq!(
            SemanticGapDischarge::try_from_code(maximum_discharge + 1),
            None
        );
        assert_eq!(SemanticGapDischarge::try_from_code(-1), None);
        assert_codes::<SemanticBudgetDimension>();
        assert_codes::<IndexedLocationIdentity>();
        assert_codes::<MoveInvalidation>();
        assert_codes::<ValuePreservation>();
        assert_codes::<ValueUseKind>();
        assert_codes::<MemoryAccessKind>();
        assert_codes::<SynchronizationOperation>();
        assert_codes::<CallContinuationKind>();
        assert_codes::<AsyncResumeKind>();
        assert_codes::<ControlEdgeKind>();
        assert_codes::<IntegerComparison>();
        assert_codes::<SwitchFactKind>();
        assert_codes::<SwitchSelectorDomain>();
        assert_codes::<MoveOutState>();
        assert_codes::<PointerRelationStrength>();
        assert_codes::<PointerAccessKind>();
        assert_codes::<PointerInvalidationCause>();
        assert_codes::<LifecycleIncompleteReason>();
        assert_codes::<PointerIncompleteReason>();
        assert_codes::<DeclarationSegmentKind>();
        assert_codes::<SemanticRole>();
        assert_codes::<AccessPathTail>();
        assert_codes::<PartialFlowOutcome>();

        assert_codes::<PartialPortTag>();
        assert_codes::<HeapSelectorTag>();
        assert_codes::<ValueKindTag>();
        assert_codes::<MultiplicityTag>();
        assert_codes::<ArgumentDomainTag>();
        assert_codes::<ExpansionTag>();
        assert_codes::<AllocationKindTag>();
        assert_codes::<MemoryLocationKindTag>();
        assert_codes::<MemoryValueCopyTag>();
        assert_codes::<CaptureModeTag>();
        assert_codes::<CaptureSourceTag>();
        assert_codes::<CallableTargetTag>();
        assert_codes::<TargetResolutionTag>();
        assert_codes::<ContinuationTag>();
        assert_codes::<ProofTag>();
        assert_codes::<CompletenessTag>();
        assert_codes::<GapSubjectTag>();
        assert_codes::<EffectTag>();
        assert_codes::<ValueFlowKindTag>();
        assert_codes::<TransferKindTag>();
        assert_codes::<TransferOperationTag>();
        assert_codes::<BackingStoreOffsetTag>();
        assert_codes::<CallableReferenceKindTag>();
        assert_codes::<SynchronizationPayloadTag>();
        assert_codes::<SynchronizationPayloadCopyTag>();
        assert_codes::<GuardPredicateTag>();
        assert_codes::<PlaceTag>();
        assert_codes::<DropBehaviorTag>();
        assert_codes::<ScopeEndAtTag>();
        assert_codes::<PointerOriginKindTag>();
        assert_codes::<PointerByteOffsetTag>();
        assert_codes::<PointerAccessWidthTag>();
        assert_codes::<PointerInvalidationTargetTag>();
        assert_codes::<IncompleteSubjectTag>();
        assert_codes::<IncompleteReasonTag>();
        assert_codes::<OutcomeTag>();
    }

    /// Stored value-flow kind codes are append-only: a new kind goes after the
    /// last one, so no stored code changes meaning. Two branches that add a
    /// kind concurrently (#9794, #9925) must both extend this list in landing
    /// order.
    #[test]
    fn value_flow_kind_codes_are_append_only() {
        let names = ValueFlowKindTag::VARIANTS
            .iter()
            .map(|tag| format!("{tag:?}"))
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "Local",
                "Transfer",
                "BackingStore",
                "IntegerOffset",
                "BackingStoreAlternative",
                "Parameter",
                "Receiver",
                "Return",
                "IndexedReturn",
                "ReferenceBoxing",
                "ReferenceUnboxing",
                "LanguageDefined",
                "ByValueCapture",
                "OwnershipUnknown",
                "AddressOf",
                "MemoryLoad",
            ]
        );
    }

    /// A tag's order cannot be checked against its declaration by the
    /// compiler. Where the IR publishes its labels in declaration order, the
    /// tag order must agree with them.
    #[test]
    fn semantic_ir_payload_tags_follow_published_label_order() {
        let samples = [
            GuardPredicate::ConstantBoolean { value: true },
            GuardPredicate::NullComparison { null_on_true: true },
            GuardPredicate::ConstantEquality {
                negated: false,
                constant: crate::analyzer::semantic::ValueId::new(0),
            },
            GuardPredicate::OrderedIntegerComparison {
                relation: IntegerComparison::LessThan,
                constant: crate::analyzer::semantic::ValueId::new(0),
            },
            GuardPredicate::OrderedFloatComparison {
                relation: IntegerComparison::LessThan,
                constant: crate::analyzer::semantic::ValueId::new(0),
            },
            GuardPredicate::NanComparison { nan_on_true: true },
            GuardPredicate::InstanceOf {
                value: crate::analyzer::semantic::ValueId::new(0),
                classes: crate::analyzer::semantic::ValueId::new(1),
            },
            GuardPredicate::ExactClass {
                value: crate::analyzer::semantic::ValueId::new(0),
                classes: crate::analyzer::semantic::ValueId::new(1),
                exact_on_true: true,
            },
            GuardPredicate::HasMember {
                value: crate::analyzer::semantic::ValueId::new(0),
                member: crate::analyzer::semantic::ValueId::new(1),
            },
            GuardPredicate::Truthy {
                value: crate::analyzer::semantic::ValueId::new(0),
            },
            GuardPredicate::Opaque {
                digest: crate::analyzer::semantic::GuardConditionDigest::from_syntax_kind("x"),
            },
            GuardPredicate::ValueEquality {
                left: crate::analyzer::semantic::ValueId::new(0),
                right: crate::analyzer::semantic::ValueId::new(1),
                negated: false,
            },
            GuardPredicate::ValueOrdering {
                left: crate::analyzer::semantic::ValueId::new(0),
                right: crate::analyzer::semantic::ValueId::new(1),
                relation: IntegerComparison::LessThan,
            },
        ];
        assert_eq!(samples.len(), GuardPredicate::LABELS.len());
        for sample in samples {
            let code = usize::try_from(GuardPredicateTag::of(&sample).code()).unwrap();
            assert_eq!(GuardPredicate::LABELS[code], sample.label());
        }
    }
}
