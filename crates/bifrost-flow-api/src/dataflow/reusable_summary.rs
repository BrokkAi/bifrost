//! Stable reusable procedure-summary contracts above query-local tabulation.
//!
//! This module holds the data of reusable summaries: boundary ports, transfers,
//! effects, evidence, completeness, the procedure summary itself, external
//! summary sets and the boundary composition algebra. The repository that
//! publishes complete summaries and the solvers that consume them stay in
//! `brokk-bifrost-flow`.

use std::fmt;
use std::mem::{size_of, size_of_val};

use brokk_bifrost_analysis::analyzer::semantic::{
    DeclarationLocator, DeclarationSegment, DeclarationSegmentKind, DispatchBoundaryKind,
    EvidenceCompleteness, ExecutionTiming, ProofStatus, SemanticArtifactKey, SemanticLocator,
    SemanticRole, StableDigest, WorkspaceMountId, WorkspaceRelativePath,
    is_unmaterialized_external_artifact_locator,
};
use brokk_bifrost_analysis::analyzer::semantic_model::UnmaterializedExternalSummaryCallShapeBinding;
use brokk_bifrost_core::hash::{HashMap, HashSet, map_with_capacity, set_with_capacity};

use super::quality::{PathQuality, PathQualityFrontier};
use super::summary_key::*;
/// Stable procedure-boundary slots. Dense semantic IDs never enter this type.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryPort {
    Receiver,
    Parameter(u32),
    NormalReturn,
    IndexedNormalReturn(u32),
    ExceptionalReturn,
    Capture(SummaryLocationKey),
    Heap(SummaryLocationKey),
    Projected {
        root: Box<SummaryPort>,
        path: brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath,
    },
}

impl SummaryPort {
    /// Heap bytes owned by this port, excluding its inline representation.
    pub fn retained_heap_bytes(&self) -> usize {
        use brokk_bifrost_analysis::analyzer::semantic::PatternProjectionStep;
        match self {
            Self::Projected { root, path } => std::mem::size_of::<Self>()
                .saturating_add(root.retained_heap_bytes())
                .saturating_add(std::mem::size_of_val(path.as_ref()))
                .saturating_add(path.iter().fold(0usize, |total, step| {
                    total.saturating_add(match step {
                        PatternProjectionStep::Named(name) => name.len(),
                        PatternProjectionStep::Variant { declaration } => declaration.len(),
                        PatternProjectionStep::Tuple(_) | PatternProjectionStep::Element => 0,
                    })
                })),
            _ => 0,
        }
    }

    pub fn root(&self) -> &Self {
        match self {
            Self::Projected { root, .. } => root,
            port => port,
        }
    }

    pub fn projection(
        &self,
    ) -> Option<&brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath> {
        match self {
            Self::Projected { path, .. } => Some(path),
            _ => None,
        }
    }

    pub fn projected(
        self,
        path: Option<&brokk_bifrost_analysis::analyzer::semantic_model::SummaryEndpointPath>,
    ) -> Self {
        assert!(
            self.projection().is_none(),
            "summary projection roots cannot be nested"
        );
        match path {
            Some(path) => Self::Projected {
                root: Box::new(self),
                path: path.clone(),
            },
            None => self,
        }
    }

    fn is_return(&self) -> bool {
        matches!(
            self.root(),
            Self::NormalReturn | Self::IndexedNormalReturn(_) | Self::ExceptionalReturn
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryExitKind {
    Normal,
    Exceptional,
}

/// One typed normal or exceptional procedure output.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryExit {
    kind: SummaryExitKind,
    port: SummaryPort,
}

impl SummaryExit {
    pub fn try_new(
        kind: SummaryExitKind,
        port: SummaryPort,
    ) -> Result<Self, SummaryValidationError> {
        if matches!(
            (kind, port.root()),
            (SummaryExitKind::Normal, SummaryPort::ExceptionalReturn)
                | (
                    SummaryExitKind::Exceptional,
                    SummaryPort::NormalReturn | SummaryPort::IndexedNormalReturn(_)
                )
        ) {
            return Err(SummaryValidationError::IncompatibleExitPort);
        }
        Ok(Self { kind, port })
    }

    pub const fn kind(&self) -> SummaryExitKind {
        self.kind
    }

    pub fn port(&self) -> &SummaryPort {
        &self.port
    }
}

/// One concrete quality alternative and the reasons for its weak axes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryEvidenceAlternative {
    quality: PathQuality,
    unproven_reasons: Box<[Box<str>]>,
    incomplete_reasons: Box<[Box<str>]>,
}

impl SummaryEvidenceAlternative {
    pub const fn quality(&self) -> PathQuality {
        self.quality
    }

    pub fn unproven_reasons(&self) -> &[Box<str>] {
        &self.unproven_reasons
    }

    pub fn incomplete_reasons(&self) -> &[Box<str>] {
        &self.incomplete_reasons
    }
}

/// Nondominated proof/completeness alternatives for one reusable row.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryEvidence {
    alternatives: Box<[SummaryEvidenceAlternative]>,
}

impl Default for SummaryEvidence {
    fn default() -> Self {
        Self::proven_complete()
    }
}

impl SummaryEvidence {
    pub fn try_new(
        unproven_reasons: Vec<String>,
        incomplete_reasons: Vec<String>,
    ) -> Result<Self, SummaryValidationError> {
        let unproven_reasons = canonicalize_reason_strings(unproven_reasons)?;
        let incomplete_reasons = canonicalize_reason_strings(incomplete_reasons)?;
        let quality = quality_from_reasons(&unproven_reasons, &incomplete_reasons);
        Ok(Self {
            alternatives: vec![SummaryEvidenceAlternative {
                quality,
                unproven_reasons,
                incomplete_reasons,
            }]
            .into_boxed_slice(),
        })
    }

    pub fn from_semantic(
        proof: &ProofStatus,
        completeness: &EvidenceCompleteness,
    ) -> Result<Self, SummaryValidationError> {
        let unproven = match proof {
            ProofStatus::Proven => Vec::new(),
            ProofStatus::Unproven(reason) => vec![reason.to_string()],
        };
        let incomplete = match completeness {
            EvidenceCompleteness::Complete => Vec::new(),
            EvidenceCompleteness::Partial(reason) => vec![reason.to_string()],
        };
        Self::try_new(unproven, incomplete)
    }

    pub fn proven_complete() -> Self {
        Self {
            alternatives: vec![SummaryEvidenceAlternative {
                quality: PathQuality::PROVEN_COMPLETE,
                unproven_reasons: Box::default(),
                incomplete_reasons: Box::default(),
            }]
            .into_boxed_slice(),
        }
    }

    pub fn is_proven(&self) -> bool {
        self.alternatives
            .iter()
            .any(|alternative| alternative.quality.is_proven())
    }

    pub fn is_complete(&self) -> bool {
        self.alternatives
            .iter()
            .any(|alternative| alternative.quality.is_complete())
    }

    pub fn alternatives(&self) -> &[SummaryEvidenceAlternative] {
        &self.alternatives
    }

    pub fn join(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        let mut alternatives = self.alternatives.to_vec();
        alternatives.extend_from_slice(&other.alternatives);
        Self::from_alternatives(alternatives)
    }

    pub fn conjoin(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        let mut alternatives = Vec::new();
        for left in &self.alternatives {
            for right in &other.alternatives {
                alternatives.push(SummaryEvidenceAlternative {
                    quality: left.quality.conjoin(right.quality),
                    unproven_reasons: merge_reason_slices(
                        &left.unproven_reasons,
                        &right.unproven_reasons,
                    )?,
                    incomplete_reasons: merge_reason_slices(
                        &left.incomplete_reasons,
                        &right.incomplete_reasons,
                    )?,
                });
            }
        }
        Self::from_alternatives(alternatives)
    }

    fn from_alternatives(
        alternatives: Vec<SummaryEvidenceAlternative>,
    ) -> Result<Self, SummaryValidationError> {
        Ok(Self {
            alternatives: canonicalize_evidence_alternatives(alternatives)?,
        })
    }
}

/// One stable input-to-exit relation.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryTransfer {
    input: SummaryPort,
    exit: SummaryExit,
    evidence: SummaryEvidence,
    preserves_member_contents: bool,
}

impl SummaryTransfer {
    pub fn try_new(
        input: SummaryPort,
        exit: SummaryExit,
        evidence: SummaryEvidence,
    ) -> Result<Self, SummaryValidationError> {
        if input.is_return() {
            return Err(SummaryValidationError::InvalidTransferInputPort);
        }
        Ok(Self {
            input,
            exit,
            evidence,
            preserves_member_contents: false,
        })
    }

    /// Record an independently established member-path preservation proof.
    pub fn with_preserved_member_contents(mut self) -> Self {
        self.preserves_member_contents = true;
        self
    }

    /// False means preservation is not proven, rather than contents change.
    pub fn preserves_member_contents(&self) -> bool {
        self.preserves_member_contents
    }

    pub fn input(&self) -> &SummaryPort {
        &self.input
    }

    pub fn exit(&self) -> &SummaryExit {
        &self.exit
    }

    pub fn evidence(&self) -> &SummaryEvidence {
        &self.evidence
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyAccessMode {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyLockOperation {
    Acquire,
    Release,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyLockMode {
    Shared,
    Exclusive,
}

/// The acquisition shape one modeled lock-acquire event carries through a
/// summary boundary (issue #3369).
///
/// `Unconditional` is a blocking acquire: the lock is held on every path that
/// reaches the call's continuation. `CallResultTrue` is the try-acquire
/// contract: the modeled call acquires the lock exactly when its boolean
/// result is true, so a consumer must bind the acquisition to structured
/// branch facts about that result and keep the failed and unconsumed paths
/// acquisition free. The condition belongs to the modeled call whose event
/// carries it; summary composition keeps it attached to the boundary result
/// that the exact return transfer identifies with that call's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryLockAcquisition {
    Unconditional,
    CallResultTrue,
}

/// The equivalence relation a reviewed concurrency model applies to one
/// stable subject. This survives composition separately from the subject's
/// current boundary path: a modeled receiver can preserve backing identity
/// even after that receiver is substituted with a caller parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencySubjectIdentity {
    Value,
    Backing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencySynchronizationOperation {
    Acquire,
    Release,
    AcquireRelease,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyAtomicOperation {
    Load,
    Store,
    ReadModifyWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyAccessSelector {
    Field(SummaryLocationKey),
    /// A statically known property key without a declaration locator.
    ///
    /// This is distinct from `Field`: runtime-backed properties such as
    /// `process.env.KEY` have a stable key but no source declaration to use
    /// as a locator.
    Property(String),
    Aggregate,
    ConstantIndex(i128),
    Index(SummaryPort),
    AnyIndex,
}

/// A stable access path rooted at a procedure boundary port.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryConcurrencyAccessPath {
    root: SummaryPort,
    selectors: Box<[SummaryConcurrencyAccessSelector]>,
}

impl SummaryConcurrencyAccessPath {
    pub fn new(root: SummaryPort, selectors: Vec<SummaryConcurrencyAccessSelector>) -> Self {
        Self {
            root,
            selectors: selectors.into_boxed_slice(),
        }
    }

    pub fn port(root: SummaryPort) -> Self {
        Self::new(root, Vec::new())
    }

    pub const fn root(&self) -> &SummaryPort {
        &self.root
    }

    pub const fn selectors(&self) -> &[SummaryConcurrencyAccessSelector] {
        &self.selectors
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryConcurrencyLockRequirement {
    lock: SummaryConcurrencyAccessPath,
    mode: SummaryConcurrencyLockMode,
}

impl SummaryConcurrencyLockRequirement {
    pub fn new(lock: SummaryConcurrencyAccessPath, mode: SummaryConcurrencyLockMode) -> Self {
        Self { lock, mode }
    }

    pub const fn lock(&self) -> &SummaryConcurrencyAccessPath {
        &self.lock
    }

    pub const fn mode(&self) -> SummaryConcurrencyLockMode {
        self.mode
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyExecutionCardinality {
    ExactlyOnce,
    ZeroOrOne,
    OneOrMore,
    ZeroOrMore,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryConcurrencyExecution {
    timing: ExecutionTiming,
    cardinality: SummaryConcurrencyExecutionCardinality,
}

impl SummaryConcurrencyExecution {
    pub const fn new(
        timing: ExecutionTiming,
        cardinality: SummaryConcurrencyExecutionCardinality,
    ) -> Self {
        Self {
            timing,
            cardinality,
        }
    }

    pub const fn immediate_once() -> Self {
        Self::new(
            ExecutionTiming::SameEvaluation,
            SummaryConcurrencyExecutionCardinality::ExactlyOnce,
        )
    }

    pub const fn timing(self) -> ExecutionTiming {
        self.timing
    }

    pub const fn cardinality(self) -> SummaryConcurrencyExecutionCardinality {
        self.cardinality
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyTargetCoverage {
    Exhaustive,
    Possible,
    Unknown,
}

/// A bounded source witness within one exact source procedure.
///
/// The owner remains attached when an effect is composed into a caller
/// summary. A consumer must reconnect that stable key to the matching live
/// procedure before interpreting the byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryConcurrencySourceWitness {
    procedure: SummaryProcedureSourceKey,
    start_byte: u32,
    end_byte: u32,
}

fn summary_source_witness_parts(
    procedure: &SemanticLocator,
    start_byte: u32,
    end_byte: u32,
) -> (SummaryProcedureSourceKey, u32, u32) {
    assert!(start_byte <= end_byte, "summary witness range is ordered");
    (
        SummaryProcedureSourceKey::from_locator(procedure),
        start_byte,
        end_byte,
    )
}

impl SummaryConcurrencySourceWitness {
    pub fn new(procedure: &SemanticLocator, start_byte: u32, end_byte: u32) -> Self {
        let (procedure, start_byte, end_byte) =
            summary_source_witness_parts(procedure, start_byte, end_byte);
        Self {
            procedure,
            start_byte,
            end_byte,
        }
    }

    pub const fn procedure(self) -> SummaryProcedureSourceKey {
        self.procedure
    }

    pub const fn start_byte(self) -> u32 {
        self.start_byte
    }

    pub const fn end_byte(self) -> u32 {
        self.end_byte
    }
}

/// A bounded source witness for one call occurrence in its owning procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryCallSourceWitness {
    procedure: SummaryProcedureSourceKey,
    start_byte: u32,
    end_byte: u32,
}

impl SummaryCallSourceWitness {
    pub fn new(procedure: &SemanticLocator, start_byte: u32, end_byte: u32) -> Self {
        let (procedure, start_byte, end_byte) =
            summary_source_witness_parts(procedure, start_byte, end_byte);
        Self {
            procedure,
            start_byte,
            end_byte,
        }
    }

    pub const fn procedure(self) -> SummaryProcedureSourceKey {
        self.procedure
    }

    pub const fn start_byte(self) -> u32 {
        self.start_byte
    }

    pub const fn end_byte(self) -> u32 {
        self.end_byte
    }
}

/// A callable supplied through a procedure boundary, or an argument of the
/// exact source invocation named by the effect witness. Source arguments are
/// not procedure parameters and are not substituted during composition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyCallable {
    Boundary(SummaryPort),
    SourceArgument(u32),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryConcurrencyTaskGroup {
    pub location: SummaryConcurrencyAccessPath,
    pub identity: SummaryConcurrencySubjectIdentity,
}

/// The spawn shape one modeled task-spawn event carries through a summary
/// boundary (issue #3371).
///
/// `Unconditional` starts the callable on every path that reaches the call's
/// continuation (`errgroup.Group.Go`, `sync.WaitGroup.Go`,
/// `time.AfterFunc`). `CallResultTrue` is the conditional-spawn contract
/// (`errgroup.Group.TryGo`): the call starts the callable exactly when its
/// boolean result reports that it did, so a consumer must bind the spawn to
/// structured branch facts about that result and keep the paths that
/// establish it false free of the spawned task. The condition belongs to the
/// modeled call whose event carries it; summary composition keeps it attached
/// to the boundary result that the exact return transfer identifies with that
/// call's result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryTaskSpawnCondition {
    Unconditional,
    CallResultTrue,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyEffectKind {
    Unsupported {
        protocol: Box<str>,
    },
    Access {
        location: SummaryConcurrencyAccessPath,
        mode: SummaryConcurrencyAccessMode,
        must_hold: Box<[SummaryConcurrencyLockRequirement]>,
    },
    Allocation {
        location: SummaryConcurrencyAccessPath,
    },
    Alias {
        source: SummaryConcurrencyAccessPath,
        target: SummaryConcurrencyAccessPath,
    },
    TaskSpawn {
        callable: SummaryConcurrencyCallable,
        target_coverage: SummaryConcurrencyTargetCoverage,
        group: Option<SummaryConcurrencyTaskGroup>,
        condition: SummaryTaskSpawnCondition,
        /// The timer object the spawn call returns, when the spawned
        /// callback belongs to a cancellable timer (`time.AfterFunc`). A
        /// later `TimerStop` or `TimerReset` on the same object binds against
        /// this boundary port.
        timer: Option<SummaryConcurrencyAccessPath>,
    },
    TaskJoin {
        group: SummaryConcurrencyTaskGroup,
    },
    /// One `sync.Once.Do`: `callable` runs at most once per `once` object,
    /// and the completion of that single execution synchronizes before the
    /// return of every `Do` on the object.
    ///
    /// The event that carries this effect is both the conditional execution
    /// of the callable and the completion barrier that publishes it, so a
    /// consumer must not replay it as an unconditional spawn or as a generic
    /// join. A completed `once` makes every later `Do` return without running
    /// the callable; the package documentation treats a panic exit the same
    /// way, because `Do` considers a panicking `f` to have returned.
    OnceDo {
        once: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
        callable: SummaryConcurrencyCallable,
        target_coverage: SummaryConcurrencyTargetCoverage,
    },
    /// One `testing.T.Run`: `callable` runs as one subtest task of the
    /// parent test node named by `group` (issue #3383).
    ///
    /// The event that carries this effect is both the subtest spawn and the
    /// same-call conditional join, so a consumer must not replay it as an
    /// unconditional spawn or as a generic group join. The consumer
    /// classifies the resolved callback itself and joins the task at the
    /// call exactly when no execution of the callback calls `Parallel` on
    /// its own parameter; the classification never crosses the summary
    /// boundary as a frozen fact.
    SubtestRun {
        callable: SummaryConcurrencyCallable,
        target_coverage: SummaryConcurrencyTargetCoverage,
        group: SummaryConcurrencyTaskGroup,
    },
    /// One `testing.T.Parallel` marking `receiver` (issue #3383). The event
    /// carries classification evidence for the enclosing `Run` callback; it
    /// creates no task and orders nothing by itself.
    SubtestParallel {
        receiver: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
    },
    /// One `testing.T.Cleanup`: `callable` runs as one deferred task after
    /// the test node named by `group` and all its subtests complete (issue
    /// #3383). The event that carries this effect is both the cleanup spawn
    /// and the scoped subtree join before the cleanup body, so a consumer
    /// must not replay it as an unconditional spawn or as a generic join.
    SubtestCleanup {
        callable: SummaryConcurrencyCallable,
        target_coverage: SummaryConcurrencyTargetCoverage,
        group: SummaryConcurrencyTaskGroup,
    },
    /// Complete reviewed-model effect inventory for one source call. Effects
    /// sharing this event may replace live model lookup only when their count
    /// agrees with this certificate and every source witness rehydrates.
    ModeledCall {
        effect_count: u32,
    },
    Lock {
        lock: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
        operation: SummaryConcurrencyLockOperation,
        mode: SummaryConcurrencyLockMode,
        acquisition: SummaryLockAcquisition,
    },
    Synchronize {
        subject: SummaryConcurrencyAccessPath,
        operation: SummaryConcurrencySynchronizationOperation,
    },
    WaitGroupAdd {
        group: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
        delta: SummaryConcurrencyInteger,
    },
    WaitGroupDone {
        group: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
    },
    WaitGroupWait {
        group: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
    },
    Atomic {
        location: SummaryConcurrencyAccessPath,
        operation: SummaryConcurrencyAtomicOperation,
    },
    Publish {
        value: SummaryConcurrencyAccessPath,
        destination: SummaryConcurrencyAccessPath,
    },
    /// The fresh allocation named by `value` has a proven complete, empty
    /// publication inventory through every procedure exit.
    Unpublished {
        value: SummaryConcurrencyAccessPath,
    },
    Escape {
        value: SummaryConcurrencyAccessPath,
    },
    OwnershipTransfer {
        value: SummaryConcurrencyAccessPath,
        destination: SummaryConcurrencyAccessPath,
    },
    /// Associate the constructed condition variable with the locker it waits
    /// on. `condition` names the construction result; `lock` names the locker
    /// stored in it for the lifetime of the condition.
    CondBind {
        condition: SummaryConcurrencyAccessPath,
        lock: SummaryConcurrencyAccessPath,
    },
    /// Release the associated locker, suspend the task, and re-acquire it
    /// before returning.
    CondWait {
        condition: SummaryConcurrencyAccessPath,
    },
    /// Wake one or every suspended waiter. The notification itself orders
    /// nothing: it can be missed, and it can resume a different waiter.
    CondNotify {
        condition: SummaryConcurrencyAccessPath,
        waiters: SummaryConcurrencyCondWaiters,
    },
    /// One `sync.Map` entry operation on the (map, key) entry named by the
    /// exact boundary ports. The kind carries the reviewed classification;
    /// the solver binds observation and guard structure.
    SyncMap {
        map: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
        /// The key port naming the entry; `Clear` names none.
        key: Option<SummaryConcurrencyAccessPath>,
        operation: SummaryConcurrencySyncMapOperation,
    },
    /// One `(*time.Timer).Stop`: when the call's boolean result is
    /// established true, the `time.AfterFunc` callback for `timer` did not
    /// and will not run. The solver binds the guard structure; the
    /// cancellation contract itself is intrinsic to the kind.
    TimerStop {
        timer: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
    },
    /// One `(*time.Timer).Reset`, which re-arms `timer` and voids the
    /// `TimerStop` cancellation downstream of it.
    TimerReset {
        timer: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
    },
    /// Close the channel identity named by an authored model port.
    ChannelClose {
        channel: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
        fresh: bool,
    },
    /// Close the channel identity from a runtime task, without a caller-task
    /// prefix that could publish caller memory.
    ChannelCloseAsync {
        channel: SummaryConcurrencyAccessPath,
        identity: SummaryConcurrencySubjectIdentity,
        fresh: bool,
    },
    /// Propagate a close from one exact model port identity to another.
    ChannelClosePropagate {
        source: SummaryConcurrencyAccessPath,
        target: SummaryConcurrencyAccessPath,
        target_fresh: bool,
    },
}

/// The documented entry-level classification of one `sync.Map` operation
/// (issue #3370).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencySyncMapOperation {
    Store,
    Delete,
    Clear,
    Load,
    Range,
    LoadOrStore,
    LoadAndDelete,
    Swap,
    CompareAndSwap,
    CompareAndDelete,
}

/// How many suspended waiters one notification can resume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyCondWaiters {
    One,
    All,
}

/// A stable scalar operand. Unknown is an explicit lack of a count proof,
/// not a zero delta and not a missing modeled effect.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryConcurrencyInteger {
    Port(SummaryPort),
    Constant(i64),
    Unknown,
}

/// Stable concurrency behavior projected at a procedure boundary.
///
/// Every subject is rooted at a [`SummaryPort`] and every occurrence is a
/// [`SummaryEventKey`]. Analyzer-local values, program points, tasks, and
/// memory-location IDs therefore cannot enter reusable or persisted content.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryConcurrencyEffect {
    event: SummaryEventKey,
    kind: SummaryConcurrencyEffectKind,
    execution: SummaryConcurrencyExecution,
    witness: Option<SummaryConcurrencySourceWitness>,
}

impl SummaryConcurrencyEffect {
    pub fn new(
        event: SummaryEventKey,
        kind: SummaryConcurrencyEffectKind,
        execution: SummaryConcurrencyExecution,
        witness: Option<SummaryConcurrencySourceWitness>,
    ) -> Self {
        Self {
            event,
            kind,
            execution,
            witness,
        }
    }

    pub fn modeled(event: SummaryEventKey, kind: SummaryConcurrencyEffectKind) -> Self {
        Self::new(
            event,
            kind,
            SummaryConcurrencyExecution::immediate_once(),
            None,
        )
    }

    pub const fn event(&self) -> SummaryEventKey {
        self.event
    }

    pub const fn kind(&self) -> &SummaryConcurrencyEffectKind {
        &self.kind
    }

    pub const fn execution(&self) -> SummaryConcurrencyExecution {
        self.execution
    }

    pub const fn witness(&self) -> Option<SummaryConcurrencySourceWitness> {
        self.witness
    }
}

/// Stable identity of one summary-visible semantic effect.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryEffectKey {
    Allocation {
        event: SummaryEventKey,
        output: SummaryPort,
    },
    Call {
        event: SummaryEventKey,
        callee: Box<SummaryDependencyKey>,
        witness: Option<SummaryCallSourceWitness>,
    },
    Escape {
        event: SummaryEventKey,
        input: SummaryPort,
    },
    UnknownCall {
        event: SummaryEventKey,
        input: SummaryPort,
    },
    /// A source-backed dispatch boundary whose affected input cannot be
    /// represented as a stable procedure port. Its evidence retains the
    /// boundary's proof and completeness without fabricating a heap location.
    UnknownCallBoundary {
        event: SummaryEventKey,
        /// Exact external dispatch source. A client may account for this
        /// boundary only with a complete reviewed inventory for that call.
        /// Unresolved, truncated, and authored unknown boundaries have none.
        external_call: Option<(SummaryEventKey, SummaryCallSourceWitness)>,
    },
    AmbiguousCall {
        event: SummaryEventKey,
        input: SummaryPort,
        candidates: Box<[SummaryDependencyKey]>,
    },
    /// Remove the named labels as a value crosses the `input`-to-`output`
    /// modeled transfer. The labels are stable, universe-independent identity
    /// strings; the taint client resolves them against its run universe and
    /// composes `TaintEdgeFunction::kill` at the transfer seam (#1923). Value
    /// flow treats them as opaque, so this variant carries no dense taint id.
    Sanitize {
        input: SummaryPort,
        output: SummaryPort,
        removed: Box<[Box<str>]>,
    },
    Concurrency(SummaryConcurrencyEffect),
}

impl SummaryEffectKey {
    /// Build a sanitize effect key with a canonical (sorted, deduplicated)
    /// label set, so two summaries that remove the same labels compare equal.
    pub fn sanitize<'a>(
        input: SummaryPort,
        output: SummaryPort,
        labels: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        let mut removed = labels
            .into_iter()
            .map(|label| label.to_owned().into_boxed_str())
            .collect::<Vec<_>>();
        removed.sort_unstable();
        removed.dedup();
        Self::Sanitize {
            input,
            output,
            removed: removed.into_boxed_slice(),
        }
    }

    pub fn ambiguous_call(
        event: SummaryEventKey,
        input: SummaryPort,
        mut candidates: Vec<SummaryDependencyKey>,
    ) -> Result<Self, SummaryValidationError> {
        candidates.sort_unstable();
        candidates.dedup();
        if candidates.is_empty() {
            return Err(SummaryValidationError::EmptyAmbiguousCallees);
        }
        if candidates.len() > MAX_AMBIGUOUS_SUMMARY_CALLEES {
            return Err(SummaryValidationError::TooManyAmbiguousCallees {
                actual: candidates.len(),
                limit: MAX_AMBIGUOUS_SUMMARY_CALLEES,
            });
        }
        Ok(Self::AmbiguousCall {
            event,
            input,
            candidates: candidates.into_boxed_slice(),
        })
    }
}

/// One effect plus its proof and completeness evidence.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryEffect {
    key: SummaryEffectKey,
    evidence: SummaryEvidence,
}

impl SummaryEffect {
    pub fn new(key: SummaryEffectKey, evidence: SummaryEvidence) -> Self {
        Self { key, evidence }
    }

    pub fn key(&self) -> &SummaryEffectKey {
        &self.key
    }

    pub fn evidence(&self) -> &SummaryEvidence {
        &self.evidence
    }
}

/// Why a current summary is not eligible for complete reuse.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SummaryIncompleteReason {
    Cancelled,
    BudgetExceeded(Box<str>),
    SemanticGap(Box<str>),
    DependencyIncomplete(SummaryDependencyFingerprint),
    ExternalModelIncomplete(ExternalSummaryContentHash),
}

impl SummaryIncompleteReason {
    /// The label this reason contributes to a checkout-independent digest.
    ///
    /// The reason payloads are deliberately excluded: the two string arms are
    /// rendered diagnostics, and `DependencyIncomplete` carries a dependency
    /// fingerprint folded from mount-bearing identities.
    pub const fn stable_label(&self) -> &'static str {
        match self {
            Self::Cancelled => "cancelled",
            Self::BudgetExceeded(_) => "budget_exceeded",
            Self::SemanticGap(_) => "semantic_gap",
            Self::DependencyIncomplete(_) => "dependency_incomplete",
            Self::ExternalModelIncomplete(_) => "external_model_incomplete",
        }
    }

    fn validate(&self) -> Result<(), SummaryValidationError> {
        match self {
            Self::BudgetExceeded(reason) | Self::SemanticGap(reason) => validate_reason(reason),
            Self::Cancelled | Self::DependencyIncomplete(_) | Self::ExternalModelIncomplete(_) => {
                Ok(())
            }
        }
    }
}

/// Completeness of the entire reusable artifact, independent of proof strength.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SummaryCompleteness {
    Complete,
    Partial(Box<[SummaryIncompleteReason]>),
}

fn validate_incomplete_reasons(
    reasons: &[SummaryIncompleteReason],
) -> Result<(), SummaryValidationError> {
    let normalized = SummaryCompleteness::partial(reasons.to_vec())?;
    if normalized.reasons() != reasons {
        return Err(SummaryValidationError::NonCanonicalIncompleteReasons);
    }
    Ok(())
}

impl SummaryCompleteness {
    pub fn partial(
        mut reasons: Vec<SummaryIncompleteReason>,
    ) -> Result<Self, SummaryValidationError> {
        for reason in &reasons {
            reason.validate()?;
        }
        reasons.sort_unstable();
        reasons.dedup();
        if reasons.is_empty() {
            return Err(SummaryValidationError::EmptyIncompleteReasons);
        }
        if reasons.len() > MAX_SUMMARY_EVIDENCE_REASONS {
            return Err(SummaryValidationError::TooManyEvidenceReasons {
                actual: reasons.len(),
                limit: MAX_SUMMARY_EVIDENCE_REASONS,
            });
        }
        Ok(Self::Partial(reasons.into_boxed_slice()))
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete)
    }

    pub fn reasons(&self) -> &[SummaryIncompleteReason] {
        match self {
            Self::Complete => &[],
            Self::Partial(reasons) => reasons,
        }
    }

    fn validate(&self) -> Result<(), SummaryValidationError> {
        match self {
            Self::Complete => Ok(()),
            Self::Partial(reasons) => validate_incomplete_reasons(reasons),
        }
    }

    fn join_alternatives(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        if self.is_complete() || other.is_complete() {
            return Ok(Self::Complete);
        }
        let mut reasons = self.reasons().to_vec();
        reasons.extend_from_slice(other.reasons());
        Self::partial(reasons)
    }

    fn conjoin(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        match (self, other) {
            (Self::Complete, Self::Complete) => Ok(Self::Complete),
            _ => {
                let mut reasons = self.reasons().to_vec();
                reasons.extend_from_slice(other.reasons());
                Self::partial(reasons)
            }
        }
    }
}

/// The producer's typed claim about one [`SummaryDimension`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SummaryDimensionStatus {
    Complete,
    Incomplete(Box<[SummaryIncompleteReason]>),
}

impl SummaryDimensionStatus {
    pub fn incomplete(
        reasons: Vec<SummaryIncompleteReason>,
    ) -> Result<Self, SummaryValidationError> {
        let SummaryCompleteness::Partial(reasons) = SummaryCompleteness::partial(reasons)? else {
            unreachable!("non-empty canonical reasons remain partial");
        };
        Ok(Self::Incomplete(reasons))
    }

    fn from_completeness(completeness: &SummaryCompleteness) -> Self {
        match completeness {
            SummaryCompleteness::Complete => Self::Complete,
            SummaryCompleteness::Partial(reasons) => Self::Incomplete(reasons.clone()),
        }
    }

    fn as_completeness(&self) -> SummaryCompleteness {
        match self {
            Self::Complete => SummaryCompleteness::Complete,
            Self::Incomplete(reasons) => SummaryCompleteness::Partial(reasons.clone()),
        }
    }

    fn validate(&self) -> Result<(), SummaryValidationError> {
        match self {
            Self::Complete => Ok(()),
            Self::Incomplete(reasons) => validate_incomplete_reasons(reasons),
        }
    }

    fn join_alternatives(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        self.as_completeness()
            .join_alternatives(&other.as_completeness())
            .map(|completeness| Self::from_completeness(&completeness))
    }

    fn conjoin(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        self.as_completeness()
            .conjoin(&other.as_completeness())
            .map(|completeness| Self::from_completeness(&completeness))
    }

    fn digest_parts(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Complete => push_digest_part(bytes, b"complete"),
            Self::Incomplete(reasons) => {
                push_digest_part(bytes, b"incomplete");
                push_digest_part(bytes, &(reasons.len() as u64).to_le_bytes());
                for reason in reasons {
                    push_digest_part(bytes, reason.stable_label().as_bytes());
                }
            }
        }
    }
}

/// The typed coverage state of one dimension. Absence means unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryDimensionState<'a> {
    Complete,
    Incomplete(&'a [SummaryIncompleteReason]),
    Unsupported,
}

/// One independently claimed dimension and its bounded coverage status.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SummaryDimensionClaim {
    dimension: SummaryDimension,
    status: SummaryDimensionStatus,
}

impl SummaryDimensionClaim {
    pub fn new(
        dimension: SummaryDimension,
        status: SummaryDimensionStatus,
    ) -> Result<Self, SummaryValidationError> {
        status.validate()?;
        Ok(Self { dimension, status })
    }

    pub const fn dimension(&self) -> SummaryDimension {
        self.dimension
    }

    pub const fn status(&self) -> &SummaryDimensionStatus {
        &self.status
    }
}

/// Canonical, independently typed coverage for every summary dimension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryDimensionCoverage {
    rows: Box<[SummaryDimensionClaim]>,
}

impl SummaryDimensionCoverage {
    pub fn try_new(mut rows: Vec<SummaryDimensionClaim>) -> Result<Self, SummaryValidationError> {
        rows.sort_unstable_by_key(|row| row.dimension);
        if let Some(index) = rows
            .windows(2)
            .position(|pair| pair[0].dimension == pair[1].dimension)
        {
            return Err(SummaryValidationError::DuplicateSummaryDimension {
                dimension: rows[index].dimension,
            });
        }
        Ok(Self {
            rows: rows.into_boxed_slice(),
        })
    }

    fn for_value_transfer(
        completeness: &SummaryCompleteness,
    ) -> Result<Self, SummaryValidationError> {
        Self::try_new(vec![SummaryDimensionClaim {
            dimension: SummaryDimension::ValueTransfer,
            status: SummaryDimensionStatus::from_completeness(completeness),
        }])
    }

    pub fn state(&self, dimension: SummaryDimension) -> SummaryDimensionState<'_> {
        match self.status_for(dimension) {
            Some(SummaryDimensionStatus::Complete) => SummaryDimensionState::Complete,
            Some(SummaryDimensionStatus::Incomplete(reasons)) => {
                SummaryDimensionState::Incomplete(reasons)
            }
            None => SummaryDimensionState::Unsupported,
        }
    }

    fn status_for(&self, dimension: SummaryDimension) -> Option<&SummaryDimensionStatus> {
        self.rows
            .binary_search_by(|row| row.dimension.cmp(&dimension))
            .ok()
            .map(|index| &self.rows[index].status)
    }

    fn join_alternatives(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        let mut rows = Vec::with_capacity(self.rows.len() + other.rows.len());
        for dimension in SummaryDimension::ALL {
            match (self.status_for(dimension), other.status_for(dimension)) {
                (None, None) => {}
                (Some(status), None) | (None, Some(status)) => {
                    rows.push(SummaryDimensionClaim {
                        dimension,
                        status: status.clone(),
                    });
                }
                (Some(left), Some(right)) => rows.push(SummaryDimensionClaim {
                    dimension,
                    status: left.join_alternatives(right)?,
                }),
            }
        }
        Self::try_new(rows)
    }

    fn conjoin(&self, other: &Self) -> Result<Self, SummaryValidationError> {
        let mut rows = Vec::with_capacity(self.rows.len().max(other.rows.len()));
        for dimension in SummaryDimension::ALL {
            match (self.status_for(dimension), other.status_for(dimension)) {
                (None, None) => {}
                // Sequential flow can corroborate a dimension only when both
                // stages actually attempted it. One stage's absent dimension
                // must not make a present stage's complete claim pass through.
                (Some(_), None) | (None, Some(_)) => {}
                (Some(left), Some(right)) => rows.push(SummaryDimensionClaim {
                    dimension,
                    status: left.conjoin(right)?,
                }),
            }
        }
        Self::try_new(rows)
    }

    fn digest_parts(&self, bytes: &mut Vec<u8>) {
        for dimension in SummaryDimension::ALL {
            push_digest_part(bytes, dimension.stable_label().as_bytes());
            match self.status_for(dimension) {
                Some(status) => status.digest_parts(bytes),
                None => push_digest_part(bytes, b"unsupported"),
            }
        }
    }

    fn retained_bytes(&self) -> usize {
        size_of_val(self.rows.as_ref()).saturating_add(
            self.rows
                .iter()
                .map(|row| match &row.status {
                    SummaryDimensionStatus::Complete => 0_usize,
                    SummaryDimensionStatus::Incomplete(reasons) => {
                        incomplete_reasons_heap_bytes(reasons)
                    }
                })
                .fold(0_usize, usize::saturating_add),
        )
    }
}

/// Stable reusable semantic effects for one exact procedure validity key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticProcedureSummary {
    model_receipt: crate::model_attribution::ModelReceipt,
    key: ProcedureSummaryKey,
    composition_root: ProcedureSummaryKey,
    recursive_topology: Box<[SummaryRecursiveEdge]>,
    transfers: Box<[SummaryTransfer]>,
    effects: Box<[SummaryEffect]>,
    dependencies: Box<[SummaryDependencyKey]>,
    completeness: SummaryCompleteness,
    coverage: SummaryDimensionCoverage,
}

impl SemanticProcedureSummary {
    pub fn try_new(
        key: ProcedureSummaryKey,
        transfers: Vec<SummaryTransfer>,
        effects: Vec<SummaryEffect>,
        dependencies: Vec<SummaryDependencyKey>,
        completeness: SummaryCompleteness,
    ) -> Result<Self, SummaryValidationError> {
        let coverage = SummaryDimensionCoverage::for_value_transfer(&completeness)?;
        let recursive_topology = recursive_edges_for_dependencies(key.identity(), &dependencies);
        Self::try_new_with_root(
            key.clone(),
            key,
            recursive_topology,
            transfers,
            effects,
            dependencies,
            coverage,
        )
    }

    /// Build a summary whose independently produced dimensions are explicit.
    ///
    /// `completeness` remains the legacy value-transfer publication claim while
    /// existing callers migrate. The explicit value-transfer coverage must make
    /// exactly that claim; all other dimensions may be absent.
    pub fn try_new_with_coverage(
        key: ProcedureSummaryKey,
        transfers: Vec<SummaryTransfer>,
        effects: Vec<SummaryEffect>,
        dependencies: Vec<SummaryDependencyKey>,
        completeness: SummaryCompleteness,
        coverage_rows: Vec<SummaryDimensionClaim>,
    ) -> Result<Self, SummaryValidationError> {
        let coverage = SummaryDimensionCoverage::try_new(coverage_rows)?;
        let Some(value_transfer) = coverage.status_for(SummaryDimension::ValueTransfer) else {
            return Err(SummaryValidationError::MissingValueTransferCoverage);
        };
        if SummaryDimensionStatus::from_completeness(&completeness) != *value_transfer {
            return Err(SummaryValidationError::ValueTransferCoverageMismatch);
        }
        let recursive_topology = recursive_edges_for_dependencies(key.identity(), &dependencies);
        Self::try_new_with_root(
            key.clone(),
            key,
            recursive_topology,
            transfers,
            effects,
            dependencies,
            coverage,
        )
    }

    fn try_new_with_root(
        key: ProcedureSummaryKey,
        composition_root: ProcedureSummaryKey,
        recursive_topology: Vec<SummaryRecursiveEdge>,
        transfers: Vec<SummaryTransfer>,
        effects: Vec<SummaryEffect>,
        dependencies: Vec<SummaryDependencyKey>,
        coverage: SummaryDimensionCoverage,
    ) -> Result<Self, SummaryValidationError> {
        let completeness = coverage
            .status_for(SummaryDimension::ValueTransfer)
            .ok_or(SummaryValidationError::MissingValueTransferCoverage)?
            .as_completeness();
        if transfers.len() > MAX_SUMMARY_TRANSFERS {
            return Err(SummaryValidationError::TooManyTransfers {
                actual: transfers.len(),
                limit: MAX_SUMMARY_TRANSFERS,
            });
        }
        if effects.len() > MAX_SUMMARY_EFFECTS {
            return Err(SummaryValidationError::TooManyEffects {
                actual: effects.len(),
                limit: MAX_SUMMARY_EFFECTS,
            });
        }
        validate_raw_effect_reference_bound(&effects)?;
        completeness.validate()?;
        coverage
            .rows
            .iter()
            .try_for_each(|row| row.status.validate())?;
        if key.identity() != composition_root.identity() {
            return Err(SummaryValidationError::CompositionRootIdentityMismatch);
        }
        let expected_root = (key != composition_root).then(|| {
            SummaryCompositionRootFingerprint::from_digest(composition_root.fingerprint())
        });
        if key.composition_root() != expected_root {
            return Err(SummaryValidationError::CompositionRootFingerprintMismatch);
        }

        let transfers = canonicalize_transfers(transfers)?;
        let effects = canonicalize_effects(effects)?;
        let dependencies = canonicalize_dependencies(dependencies)?;
        let recursive_topology =
            canonicalize_recursive_topology(recursive_topology, key.identity(), &dependencies)?;
        if key.dependencies() != SummaryDependencyFingerprint::from_dependencies(&dependencies) {
            return Err(SummaryValidationError::DependencyFingerprintMismatch);
        }
        validate_effect_dependencies(&effects, &dependencies)?;
        if key.recursive_group().is_none()
            && dependencies
                .iter()
                .any(|dependency| matches!(dependency, SummaryDependencyKey::Recursive(_)))
        {
            return Err(SummaryValidationError::RecursiveDependencyWithoutGroup);
        }
        if completeness.is_complete() && transfers.iter().any(|row| !row.evidence.is_complete()) {
            return Err(SummaryValidationError::CompleteSummaryHasIncompleteTransfer);
        }
        if completeness.is_complete()
            && effects.iter().any(|row| {
                !row.evidence.is_complete()
                    && !matches!(row.key, SummaryEffectKey::UnknownCallBoundary { .. })
            })
        {
            return Err(SummaryValidationError::CompleteSummaryHasIncompleteEffect);
        }

        Ok(Self {
            model_receipt: Default::default(),
            key,
            composition_root,
            recursive_topology,
            transfers,
            effects,
            dependencies,
            completeness,
            coverage,
        })
    }

    pub fn model_receipt(&self) -> &crate::model_attribution::ModelReceipt {
        &self.model_receipt
    }

    pub fn with_model_receipt(mut self, receipt: crate::model_attribution::ModelReceipt) -> Self {
        self.model_receipt = receipt;
        self
    }

    pub fn key(&self) -> &ProcedureSummaryKey {
        &self.key
    }

    pub fn recursive_topology(&self) -> &[SummaryRecursiveEdge] {
        &self.recursive_topology
    }

    pub const fn origin(&self) -> &SummaryOrigin {
        self.key.origin()
    }

    pub fn transfers(&self) -> &[SummaryTransfer] {
        &self.transfers
    }

    pub fn effects(&self) -> &[SummaryEffect] {
        &self.effects
    }

    pub fn dependencies(&self) -> &[SummaryDependencyKey] {
        &self.dependencies
    }

    pub const fn recursive_group(&self) -> Option<SummaryRecursiveGroupKey> {
        self.key.recursive_group()
    }

    pub const fn completeness(&self) -> &SummaryCompleteness {
        &self.completeness
    }

    pub const fn coverage(&self) -> &SummaryDimensionCoverage {
        &self.coverage
    }

    /// Conservative retained heap estimate including the repository's cloned map key.
    pub fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            .saturating_add(size_of::<ProcedureSummaryKey>())
            .saturating_add(procedure_key_heap_bytes(&self.key).saturating_mul(2))
            .saturating_add(size_of::<ProcedureSummaryKey>())
            .saturating_add(procedure_key_heap_bytes(&self.composition_root))
            .saturating_add(size_of_val(self.recursive_topology()))
            .saturating_add(
                self.recursive_topology
                    .iter()
                    .map(recursive_edge_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.transfers()))
            .saturating_add(
                self.transfers
                    .iter()
                    .map(|row| evidence_heap_bytes(&row.evidence))
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.effects()))
            .saturating_add(
                self.effects
                    .iter()
                    .map(effect_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(size_of_val(self.dependencies()))
            .saturating_add(
                self.dependencies
                    .iter()
                    .map(dependency_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            )
            .saturating_add(completeness_heap_bytes(&self.completeness))
            .saturating_add(self.coverage.retained_bytes())
            .saturating_add(crate::model_attribution::model_receipt_heap_bytes(
                &self.model_receipt,
            ))
    }

    /// Whether two revisions of one procedure publish the same summary output.
    ///
    /// This compares exactly what a caller consumes -- the boundary transfers,
    /// the declared effects, and the completeness claim -- and deliberately
    /// ignores the key. A caller reads none of the key: the key exists so a
    /// cache can find this summary, not so a caller can reason about it. Two
    /// revisions whose keys differ but whose outputs agree therefore give every
    /// caller the same answer, which is the fact
    /// [`brokk_bifrost_analysis::analyzer::invalidation::RetentionReason::DependencyOutputUnchanged`]
    /// reports (#2449).
    ///
    /// One boundary is worth stating because it limits what this can prove
    /// today. A `SummaryEffectKey::Call` event key hashes the *owner's* identity
    /// fingerprint, so a procedure that calls anything republishes different
    /// effect bytes after any edit to its own file, even a comment. The
    /// comparison is therefore exact for a leaf and conservative for a caller:
    /// it never claims equality that does not hold, and until the call event
    /// key is derived from the call site rather than the owner it will miss
    /// some genuine equalities.
    pub fn output_equivalent(&self, other: &Self) -> bool {
        self.transfers == other.transfers
            && self.effects == other.effects
            && self.completeness == other.completeness
            && self.coverage == other.coverage
            && self.model_receipt == other.model_receipt
    }

    /// A checkout-independent digest of what this summary answers, for a read
    /// ledger (issue: impact-sliced `--diff-base`, Milestone 5).
    ///
    /// Deliberately not a hash of the transfer and effect rows. Every effect
    /// carries a [`SummaryEventKey`], and the typestate projection mints those
    /// from the owning artifact's mount-bearing
    /// `SemanticArtifactKey::fingerprint` (`typestate::production`), so a
    /// digest over the rows would differ between two checkouts of the same
    /// content and no read a base recorded could ever verify against a head.
    ///
    /// What is folded instead is exact enough because of what the identity
    /// already binds. [`ProcedureSummaryIdentity::read_fingerprint`] folds the
    /// procedure's artifact content, its declaration, the schema and semantics
    /// versions, the context key and the engine the summary was derived by.
    /// Two summaries retained under equal read identities were therefore
    /// derived from equal content by equal engines, so they answer the same
    /// question. This digest adds the rest of the key that is mount-free and
    /// workspace-content-free -- the dependency closure by read identity, the
    /// recursive group's size, whether the summary is composed -- together
    /// with the completeness and the row counts, so a repository that answered
    /// with a different revision under one identity still shows a different
    /// answer.
    ///
    /// Read identities rather than public fingerprints throughout, because
    /// this digest is the *answer* half of a recorded read and the question
    /// half is a read identity: a content digest that folded the whole
    /// workspace's content identity would differ between the run that recorded
    /// it and the run that verifies it however little moved, and every
    /// verification would report a change that is not one.
    pub fn public_content_digest(&self) -> StableDigest {
        let mut bytes = Vec::new();
        push_digest_part(&mut bytes, b"bifrost-procedure-summary-public-content-v4");
        push_digest_part(
            &mut bytes,
            self.key.identity().read_fingerprint().as_bytes(),
        );
        push_digest_part(&mut bytes, &(self.dependencies.len() as u64).to_le_bytes());
        for dependency in &self.dependencies {
            match dependency {
                SummaryDependencyKey::Complete(_) => push_digest_part(&mut bytes, b"complete"),
                SummaryDependencyKey::Recursive(_) => push_digest_part(&mut bytes, b"recursive"),
            }
            push_digest_part(
                &mut bytes,
                dependency.identity().read_fingerprint().as_bytes(),
            );
        }
        match self.key.recursive_group() {
            Some(group) => {
                push_digest_part(&mut bytes, b"recursive-group");
                push_digest_part(&mut bytes, &group.member_count().to_le_bytes());
            }
            None => push_digest_part(&mut bytes, b"nonrecursive"),
        }
        push_digest_part(
            &mut bytes,
            if self.key == self.composition_root {
                b"base".as_slice()
            } else {
                b"composed".as_slice()
            },
        );
        push_digest_part(&mut bytes, &(self.transfers.len() as u64).to_le_bytes());
        push_digest_part(&mut bytes, &(self.effects.len() as u64).to_le_bytes());
        self.coverage.digest_parts(&mut bytes);
        match &self.completeness {
            SummaryCompleteness::Complete => push_digest_part(&mut bytes, b"complete"),
            SummaryCompleteness::Partial(reasons) => {
                push_digest_part(&mut bytes, b"partial");
                push_digest_part(&mut bytes, &(reasons.len() as u64).to_le_bytes());
                for reason in reasons {
                    push_digest_part(&mut bytes, reason.stable_label().as_bytes());
                }
            }
        }
        push_digest_part(
            &mut bytes,
            &[u8::from(self.model_receipt.approximate_contributed)],
        );
        push_digest_part(&mut bytes, &[u8::from(self.model_receipt.truncated)]);
        push_digest_part(
            &mut bytes,
            &(self.model_receipt.total_lower_bound as u64).to_le_bytes(),
        );
        for item in &self.model_receipt.contributors {
            push_digest_part(&mut bytes, &[item.role as u8]);
            push_digest_part(&mut bytes, item.pack_digest.as_bytes());
            push_digest_part(&mut bytes, item.record_id.as_bytes());
            push_digest_part(&mut bytes, item.built_from.as_bytes());
            push_digest_part(&mut bytes, item.resolved.as_bytes());
            push_digest_part(&mut bytes, item.direction.as_bytes());
            for kind in &item.mismatch_kinds {
                push_digest_part(&mut bytes, kind.as_bytes());
            }
            push_digest_part(&mut bytes, item.selection_rule_id.as_bytes());
            push_digest_part(&mut bytes, &item.selection_rule_version.to_le_bytes());
        }
        StableDigest::sha256(bytes)
    }

    /// Join alternative effects for the same exact summary identity.
    pub fn join(&self, other: &Self) -> Result<Self, SummaryCompositionError> {
        if self.key != other.key {
            return Err(SummaryCompositionError::KeyMismatch);
        }
        if self.dependencies != other.dependencies {
            return Err(SummaryCompositionError::DependencyMismatch);
        }
        if self.composition_root != other.composition_root {
            return Err(SummaryCompositionError::CompositionRootMismatch);
        }
        if self.recursive_topology != other.recursive_topology {
            return Err(SummaryCompositionError::RecursiveTopologyMismatch);
        }

        let mut transfers = self.transfers.to_vec();
        transfers.extend_from_slice(&other.transfers);
        let mut effects = self.effects.to_vec();
        effects.extend_from_slice(&other.effects);
        let transfers =
            canonicalize_transfers(transfers).map_err(SummaryCompositionError::InvalidResult)?;
        let effects =
            canonicalize_effects(effects).map_err(SummaryCompositionError::InvalidResult)?;
        Self::try_new_with_root(
            self.key.clone(),
            self.composition_root.clone(),
            self.recursive_topology.to_vec(),
            transfers.into_vec(),
            effects.into_vec(),
            self.dependencies.to_vec(),
            self.coverage
                .join_alternatives(&other.coverage)
                .map_err(SummaryCompositionError::InvalidResult)?,
        )
        .map(|summary| {
            summary.with_model_receipt(crate::model_attribution::model_receipt_merge(
                &self.model_receipt,
                &other.model_receipt,
                crate::model_attribution::SUMMARY_RECEIPT_CAP,
            ))
        })
        .map_err(SummaryCompositionError::InvalidResult)
    }

    /// Compose `next` after this summary under an explicit boundary map.
    pub fn compose(
        &self,
        next: &Self,
        call_event: SummaryEventKey,
        boundaries: &SummaryBoundaryMap,
    ) -> Result<Self, SummaryCompositionError> {
        if !summary_families_compatible(self.key.identity(), next.key.identity()) {
            return Err(SummaryCompositionError::IncompatibleSummaryFamilies);
        }

        let (transfers, invocation_evidence) =
            compose_summary_transfers(&self.transfers, &next.transfers, boundaries)?;
        let mut effects = self.effects.to_vec();
        let mut dependencies = self.dependencies.to_vec();
        let invoked = invocation_evidence.is_some();
        if let Some(invocation_evidence) = invocation_evidence {
            let next_dependency = if self.key.recursive_group().is_some()
                && self.key.recursive_group() == next.key.recursive_group()
            {
                SummaryDependencyKey::recursive(next.composition_root.identity().clone())
            } else {
                SummaryDependencyKey::complete(next.composition_root.clone())
            };
            dependencies.push(next_dependency.clone());
            dependencies.extend_from_slice(&next.dependencies);
            effects.push(SummaryEffect::new(
                SummaryEffectKey::Call {
                    event: call_event,
                    callee: Box::new(next_dependency),
                    witness: None,
                },
                invocation_evidence.clone(),
            ));
            for effect in &next.effects {
                effects.push(SummaryEffect::new(
                    substitute_composed_concurrency_effect(&effect.key, boundaries),
                    invocation_evidence
                        .conjoin(&effect.evidence)
                        .map_err(SummaryCompositionError::InvalidResult)?,
                ));
            }
        }
        let coverage = if invoked {
            self.coverage
                .conjoin(&next.coverage)
                .map_err(SummaryCompositionError::InvalidResult)?
        } else {
            self.coverage.clone()
        };
        let effects =
            canonicalize_effects(effects).map_err(SummaryCompositionError::InvalidResult)?;
        let dependencies = canonicalize_dependencies(dependencies)
            .map_err(SummaryCompositionError::InvalidResult)?;
        let mut recursive_topology = self.recursive_topology.to_vec();
        if invoked
            && self.key.recursive_group().is_some()
            && self.key.recursive_group() == next.key.recursive_group()
        {
            recursive_topology.push(SummaryRecursiveEdge::new(
                self.key.identity().clone(),
                next.composition_root.identity().clone(),
            ));
        }
        let output_key = ProcedureSummaryKey::try_new_composed(
            self.key.identity().clone(),
            &dependencies,
            self.key.recursive_group(),
            &self.composition_root,
        )
        .map_err(SummaryCompositionError::InvalidResult)?;
        Self::try_new_with_root(
            output_key,
            self.composition_root.clone(),
            recursive_topology,
            transfers.into_vec(),
            effects.into_vec(),
            dependencies.into_vec(),
            coverage,
        )
        .map(|summary| {
            summary.with_model_receipt(if invoked {
                crate::model_attribution::model_receipt_merge(
                    &self.model_receipt,
                    &next.model_receipt,
                    crate::model_attribution::SUMMARY_RECEIPT_CAP,
                )
            } else {
                self.model_receipt.clone()
            })
        })
        .map_err(SummaryCompositionError::InvalidResult)
    }
}

/// Source-independent target identity used to match an external procedure
/// summary to a structured dispatch boundary.
///
/// Source anchors are intentionally absent: editing coordinates in an indexed
/// library must not change model selection. Artifact revision and model content
/// remain part of the selected summary's own cache identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSummaryTarget {
    mount: WorkspaceMountId,
    path: WorkspaceRelativePath,
    language: brokk_bifrost_analysis::analyzer::semantic::SemanticLanguage,
    declaration: DeclarationLocator,
}

impl ExternalSummaryTarget {
    const INTERNAL_SUMMARY_SEGMENT_PREFIX: &'static str = "bifrost.semantic-summary.";

    pub fn from_summary(summary: &SemanticProcedureSummary) -> Self {
        Self {
            mount: summary.key().artifact().mount(),
            path: summary.key().artifact().path().clone(),
            language: summary.key().artifact().language(),
            declaration: summary.key().declaration().clone(),
        }
    }

    /// Build an exact source-independent target from a resolver-owned
    /// procedure locator. Synthetic unmaterialized-external targets can then
    /// index one semantic summary under each exact call shape selected for a
    /// variadic declaration.
    pub fn from_locator(locator: &SemanticLocator) -> Option<Self> {
        (locator.role() == SemanticRole::Procedure).then(|| Self {
            mount: locator.mount(),
            path: locator.path().clone(),
            language: locator.language(),
            declaration: locator.declaration().clone(),
        })
    }

    /// Build a flow-internal procedure identity beneath one formal external
    /// declaration. This distinguishes overlapping authored records while
    /// exact resolver call shapes remain aliases rather than summary keys.
    /// The external model id is later checked against the bound summary's
    /// origin before an alias set accepts the mapping.
    pub fn internal_summary_locator(
        formal: &SemanticLocator,
        external_model_id: &str,
    ) -> Option<SemanticLocator> {
        if !is_unmaterialized_external_artifact_locator(formal) || external_model_id.is_empty() {
            return None;
        }
        let mut segments = formal.declaration().segments().to_vec();
        segments.push(
            DeclarationSegment::named(
                DeclarationSegmentKind::LocalFunction,
                format!(
                    "{}{external_model_id}",
                    Self::INTERNAL_SUMMARY_SEGMENT_PREFIX
                ),
                formal.anchor(),
                0,
            )
            .ok()?,
        );
        Some(SemanticLocator::new(
            formal.mount(),
            formal.path().clone(),
            formal.language(),
            DeclarationLocator::new(segments).ok()?,
            SemanticRole::Procedure,
            formal.anchor(),
        ))
    }

    fn compare_locator(&self, locator: &SemanticLocator) -> std::cmp::Ordering {
        self.mount
            .cmp(&locator.mount())
            .then_with(|| self.path.cmp(locator.path()))
            .then_with(|| self.language.cmp(&locator.language()))
            .then_with(|| self.declaration.cmp(locator.declaration()))
    }

    pub const fn mount(&self) -> WorkspaceMountId {
        self.mount
    }

    pub fn path(&self) -> &WorkspaceRelativePath {
        &self.path
    }

    pub const fn language(&self) -> brokk_bifrost_analysis::analyzer::semantic::SemanticLanguage {
        self.language
    }

    pub fn declaration(&self) -> &DeclarationLocator {
        &self.declaration
    }

    fn stable_fingerprint(&self) -> StableDigest {
        let mut bytes = Vec::new();
        push_digest_part(&mut bytes, b"bifrost-external-summary-target-v1");
        // Keep target aliases portable for the same reason external procedure
        // identities omit the workspace-derived mount and source anchors.
        push_digest_part(&mut bytes, self.path.as_str().as_bytes());
        push_digest_part(&mut bytes, self.language.stable_label().as_bytes());
        for segment in self.declaration.segments() {
            push_portable_declaration_segment(&mut bytes, segment);
        }
        StableDigest::sha256(bytes)
    }
}

/// Every entry names a formal slot. A rest formal binds any number of actuals,
/// so entries may repeat and the map may be longer than the formal count; a
/// repeated formal that a summary port names is rejected by
/// `mapped_summary_uses_supported_transfer_ports`.
#[cfg(test)]
fn is_valid_actual_to_formal_mapping(mapping: &[u32], formal_parameter_count: u32) -> bool {
    u32::try_from(mapping.len()).is_ok()
        && mapping
            .iter()
            .all(|formal| *formal < formal_parameter_count)
}

/// Whether a summary can be read through a non-identity actual-to-formal
/// mapping. Transfers and effects both name formal ports; call-site readers
/// translate a transfer's ports through the mapping and match a sanitize
/// effect against the transfer's formal ports, so any effect whose ports are
/// formal parameters, the receiver or a return is mapping-independent. A
/// capture or heap port, and a concurrency effect, has no proven translation.
/// A parameter port is read through at most one actual: a formal that several
/// actuals share (a rest formal) cannot be named by any port, because call-site
/// readers take the single actual bound to a port's formal.
fn mapped_summary_uses_supported_transfer_ports(
    summary: &SemanticProcedureSummary,
    formal_parameter_count: usize,
    mapping: &[u32],
) -> bool {
    use brokk_bifrost_analysis::analyzer::semantic_model::{
        MappedSummaryPortKind as Kind, mapped_summary_ports_supported,
    };
    let mut ports = Vec::new();
    let mut add = |port: &SummaryPort| {
        ports.push(match port.root() {
            SummaryPort::Parameter(ordinal) => Kind::Parameter(*ordinal),
            SummaryPort::Capture(_) | SummaryPort::Heap(_) => Kind::UnsupportedMappedRoot,
            SummaryPort::Receiver => Kind::Receiver,
            SummaryPort::NormalReturn
            | SummaryPort::IndexedNormalReturn(_)
            | SummaryPort::ExceptionalReturn => Kind::Return,
            SummaryPort::Projected { .. } => {
                unreachable!("summary projection roots cannot be nested")
            }
        })
    };
    for transfer in summary.transfers() {
        add(transfer.input());
        add(transfer.exit().port());
    }
    let mut concurrency = false;
    for effect in summary.effects() {
        match effect.key() {
            SummaryEffectKey::Allocation { output, .. } => add(output),
            SummaryEffectKey::Escape { input, .. }
            | SummaryEffectKey::UnknownCall { input, .. }
            | SummaryEffectKey::AmbiguousCall { input, .. } => add(input),
            SummaryEffectKey::Sanitize { input, output, .. } => {
                add(input);
                add(output);
            }
            SummaryEffectKey::Call { .. } | SummaryEffectKey::UnknownCallBoundary { .. } => {}
            SummaryEffectKey::Concurrency(_) => concurrency = true,
        }
    }
    mapped_summary_ports_supported(ports, concurrency, formal_parameter_count, mapping)
}

fn push_actual_to_formal_fingerprint(bytes: &mut Vec<u8>, mapping: &[u32]) {
    bytes.extend_from_slice(b"bifrost.external-summary-actual-to-formal.v1\0");
    bytes.extend_from_slice(
        &u64::try_from(mapping.len())
            .expect("mapping length fits the fingerprint format")
            .to_le_bytes(),
    );
    for formal in mapping {
        bytes.extend_from_slice(&formal.to_le_bytes());
    }
}

/// Positional binding adds no bytes, so the fingerprints of established
/// sets do not move.
fn push_call_shape_fingerprint(bytes: &mut Vec<u8>, shape: ExternalSummaryCallShape<'_>) {
    if let Some(mapping) = shape.actual_to_formal {
        push_actual_to_formal_fingerprint(bytes, mapping);
    }
    if shape.receiver_binds_first_formal {
        bytes.extend_from_slice(b"bifrost.external-summary-receiver-first-formal.v1\0");
    }
    if shape.authority == ExternalSummaryShapeAuthority::ResolverValidated {
        bytes.extend_from_slice(b"bifrost.external-summary-resolver-validated-shape.v1\0");
    }
    if shape.authority == ExternalSummaryShapeAuthority::PossibleRuntimeTarget {
        bytes.extend_from_slice(b"bifrost.external-summary-possible-shape.v1\0");
    }
}

fn summary_binding_fingerprint(
    summary_fingerprint: StableDigest,
    shape: ExternalSummaryCallShape<'_>,
) -> ExternalSummarySetFingerprint {
    let mut bytes = summary_fingerprint.as_bytes().to_vec();
    push_call_shape_fingerprint(&mut bytes, shape);
    ExternalSummarySetFingerprint::hash_bytes(&bytes)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum SemanticSummarySetValidationError {
    Incomplete,
    AmbiguousKey,
}

#[doc(hidden)]
pub fn canonicalize_semantic_summary_items<T>(
    mut items: Vec<T>,
    summary: impl Fn(&T) -> &SemanticProcedureSummary,
    require_complete: bool,
) -> Result<Box<[T]>, SemanticSummarySetValidationError> {
    if require_complete
        && items
            .iter()
            .any(|item| !summary(item).completeness().is_complete())
    {
        return Err(SemanticSummarySetValidationError::Incomplete);
    }
    items.sort_unstable_by(|left, right| summary(left).key().cmp(summary(right).key()));
    if items
        .windows(2)
        .any(|pair| summary(&pair[0]).key() == summary(&pair[1]).key())
    {
        return Err(SemanticSummarySetValidationError::AmbiguousKey);
    }
    Ok(items.into_boxed_slice())
}

#[doc(hidden)]
pub type SemanticSummaryArtifactIndex =
    HashMap<SemanticArtifactKey, HashMap<DeclarationLocator, usize>>;

#[doc(hidden)]
pub fn canonical_semantic_summaries_by_artifact(
    summaries: Vec<&SemanticProcedureSummary>,
) -> Result<
    (
        Box<[&SemanticProcedureSummary]>,
        SemanticSummaryArtifactIndex,
    ),
    SemanticSummarySetValidationError,
> {
    canonical_semantic_summaries_by_artifact_admitted(summaries, |summary| {
        summary.completeness().is_complete()
    })
}

#[doc(hidden)]
pub fn canonical_protocol_summaries_by_artifact(
    summaries: Vec<&SemanticProcedureSummary>,
) -> Result<
    (
        Box<[&SemanticProcedureSummary]>,
        SemanticSummaryArtifactIndex,
    ),
    SemanticSummarySetValidationError,
> {
    canonical_semantic_summaries_by_artifact_admitted(summaries, |summary| {
        matches!(
            summary.coverage().state(SummaryDimension::Protocol),
            SummaryDimensionState::Complete
        )
    })
}

fn canonical_semantic_summaries_by_artifact_admitted(
    summaries: Vec<&SemanticProcedureSummary>,
    admitted: impl Fn(&SemanticProcedureSummary) -> bool,
) -> Result<
    (
        Box<[&SemanticProcedureSummary]>,
        SemanticSummaryArtifactIndex,
    ),
    SemanticSummarySetValidationError,
> {
    if summaries.iter().any(|summary| !admitted(summary)) {
        return Err(SemanticSummarySetValidationError::Incomplete);
    }
    let summaries = canonicalize_semantic_summary_items(summaries, |summary| *summary, false)?;
    let mut by_artifact: SemanticSummaryArtifactIndex = HashMap::default();
    for (index, summary) in summaries.iter().enumerate() {
        if by_artifact
            .entry(summary.key().artifact().clone())
            .or_default()
            .insert(summary.key().declaration().clone(), index)
            .is_some()
        {
            return Err(SemanticSummarySetValidationError::AmbiguousKey);
        }
    }
    Ok((summaries, by_artifact))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExternalSummaryEntry {
    target: ExternalSummaryTarget,
    summary: SemanticProcedureSummary,
    actual_to_formal: Option<Box<[u32]>>,
    receiver_binds_first_formal: bool,
    authority: ExternalSummaryShapeAuthority,
}

/// Which external target of a call an authorization covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExternalSummaryCallSlot {
    Declared,
    Executed,
}

/// Stable identity of a particular call occurrence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExternalSummaryCallIdentity(StableDigest);

impl ExternalSummaryCallIdentity {
    pub fn for_call(call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle) -> Self {
        Self(
            brokk_bifrost_analysis::analyzer::semantic_model::receiver_adjustment_call_identity(
                call,
            ),
        )
    }

    #[doc(hidden)]
    pub const fn from_digest(digest: StableDigest) -> Self {
        Self(digest)
    }

    pub const fn digest(self) -> StableDigest {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallAuthorizedUnmaterializedSummaryBinding {
    pub call: ExternalSummaryCallIdentity,
    pub slot: ExternalSummaryCallSlot,
    pub binding: UnmaterializedExternalSummaryCallShapeBinding,
}

impl CallAuthorizedUnmaterializedSummaryBinding {
    pub fn for_call(
        call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        slot: ExternalSummaryCallSlot,
        binding: UnmaterializedExternalSummaryCallShapeBinding,
    ) -> Self {
        Self {
            call: ExternalSummaryCallIdentity::for_call(call),
            slot,
            binding,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExternalSummaryCallAuthorization {
    call: ExternalSummaryCallIdentity,
    target: ExternalSummaryTarget,
    slot: ExternalSummaryCallSlot,
    summary_index: u32,
    actual_to_formal: Option<Box<[u32]>>,
    receiver_binds_first_formal: bool,
    authority: ExternalSummaryShapeAuthority,
}

/// Whether actual-to-formal applicability came from the resolver's binding.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ExternalSummaryShapeAuthority {
    #[default]
    Unchecked,
    ResolverValidated,
    PossibleRuntimeTarget,
}

/// How one bound target's call actuals reach its summary's formals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExternalSummaryCallShape<'a> {
    /// Formal ordinal of each written argument, or `None` for positional
    /// binding.
    pub actual_to_formal: Option<&'a [u32]>,
    /// The call's receiver binds formal 0: a reduced-form extension call
    /// `v.M(args...)` of a static method. `actual_to_formal` then maps the
    /// written arguments to the formals after it.
    pub receiver_binds_first_formal: bool,
    pub authority: ExternalSummaryShapeAuthority,
}

/// Canonical query-scoped index for compatible externally supplied procedure
/// summaries. It resolves boundary locators without fabricating a live
/// [`brokk_bifrost_analysis::analyzer::semantic::ProcedureHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalSemanticSummarySet {
    receiver_adjustments: Box<
        [(
            StableDigest,
            Box<[brokk_bifrost_analysis::analyzer::semantic_model::ReceiverAdjustment]>,
        )],
    >,
    entries: Box<[ExternalSummaryEntry]>,
    unmaterialized_summaries: Box<[SemanticProcedureSummary]>,
    call_authorizations: Box<[ExternalSummaryCallAuthorization]>,
    fingerprint: ExternalSummarySetFingerprint,
    compatibility: Option<ExternalSummaryCompatibilityKey>,
}

impl Default for ExternalSemanticSummarySet {
    fn default() -> Self {
        Self {
            receiver_adjustments: Box::default(),
            entries: Box::default(),
            unmaterialized_summaries: Box::default(),
            call_authorizations: Box::default(),
            fingerprint: ExternalSummarySetFingerprint::hash_bytes(
                b"bifrost-external-summary-set/v1\0",
            ),
            compatibility: None,
        }
    }
}

impl ExternalSemanticSummarySet {
    pub fn try_new(
        summaries: Vec<SemanticProcedureSummary>,
        compatibility: ExternalSummaryCompatibilityKey,
    ) -> Result<Self, ExternalSummarySetError> {
        let summaries = canonicalize_semantic_summary_items(summaries, |summary| summary, false)
            .map_err(|_| ExternalSummarySetError::AmbiguousTarget)?;
        let entries = summaries
            .into_vec()
            .into_iter()
            .map(|summary| ExternalSummaryEntry {
                target: ExternalSummaryTarget::from_summary(&summary),
                summary,
                actual_to_formal: None,
                receiver_binds_first_formal: false,
                authority: ExternalSummaryShapeAuthority::Unchecked,
            })
            .collect();
        Self::try_new_entries(entries, compatibility)
    }

    /// Build a query-scoped set from analyzer-proven exact call-shape bindings.
    ///
    /// The opaque binding proves that an activated authored target applies to
    /// one resolver-owned unmaterialized-external actual arity. Flow derives
    /// the internal summary locator itself, then checks that the lowered
    /// summary carries the proven external model id at exactly that locator.
    /// No caller can supply raw sibling ordinals and relabel a fixed summary.
    ///
    /// Several actual targets may map to identical clones of one semantic
    /// summary. A target still has at most one summary, and one summary key
    /// cannot carry differing bodies across aliases.
    pub fn try_new_with_call_authorized_unmaterialized_bindings(
        summaries: Vec<SemanticProcedureSummary>,
        mut unmaterialized_summaries: Vec<SemanticProcedureSummary>,
        bindings: Vec<CallAuthorizedUnmaterializedSummaryBinding>,
        compatibility: ExternalSummaryCompatibilityKey,
    ) -> Result<Self, ExternalSummarySetError> {
        let entries: Vec<_> = summaries
            .into_iter()
            .map(|summary| ExternalSummaryEntry {
                target: ExternalSummaryTarget::from_summary(&summary),
                summary,
                actual_to_formal: None,
                receiver_binds_first_formal: false,
                authority: ExternalSummaryShapeAuthority::Unchecked,
            })
            .collect();
        let mut all_by_key: Vec<&SemanticProcedureSummary> = entries
            .iter()
            .map(|entry| &entry.summary)
            .chain(unmaterialized_summaries.iter())
            .collect();
        for summary in &all_by_key {
            if !matches!(summary.origin(), SummaryOrigin::External(_)) {
                return Err(ExternalSummarySetError::InferredSummary);
            }
            if !compatibility.matches_key(summary.key()) {
                return Err(ExternalSummarySetError::IncompatibleSummary);
            }
        }
        all_by_key.sort_unstable_by(|a, b| a.key().cmp(b.key()));
        if all_by_key
            .windows(2)
            .any(|pair| pair[0].key() == pair[1].key() && pair[0] != pair[1])
        {
            return Err(ExternalSummarySetError::InconsistentSummaryKey);
        }
        unmaterialized_summaries.sort_unstable_by(|a, b| a.key().cmp(b.key()));
        unmaterialized_summaries.dedup_by(|a, b| a.key() == b.key());
        let mut by_target = std::collections::BTreeMap::new();
        for (index, summary) in unmaterialized_summaries.iter().enumerate() {
            if by_target
                .insert(ExternalSummaryTarget::from_summary(summary), index)
                .is_some()
            {
                return Err(ExternalSummarySetError::AmbiguousTarget);
            }
        }
        let mut authorizations = Vec::with_capacity(bindings.len());
        for CallAuthorizedUnmaterializedSummaryBinding {
            call,
            slot,
            binding,
        } in bindings
        {
            let Some(actual) = ExternalSummaryTarget::from_locator(binding.actual_locator()) else {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            };
            let Some(formal) = ExternalSummaryTarget::from_locator(binding.formal_locator()) else {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            };
            let Some(internal_locator) = ExternalSummaryTarget::internal_summary_locator(
                binding.formal_locator(),
                binding.model_id(),
            ) else {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            };
            let Some(internal) = ExternalSummaryTarget::from_locator(&internal_locator) else {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            };
            let Some(&index) = by_target.get(&internal) else {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            };
            let summary = &unmaterialized_summaries[index];
            let SummaryOrigin::External(origin) = summary.origin() else {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            };
            let actual_to_formal = binding
                .actual_to_formal()
                .map(|mapping| mapping.to_vec().into_boxed_slice());
            let formal_parameter_count = formal
                .declaration
                .segments()
                .last()
                .map(|segment| segment.sibling_ordinal())
                .and_then(|count| usize::try_from(count).ok());
            let receiver_binds_first_formal = binding.receiver_binds_first_formal();
            let valid_alias = match actual_to_formal.as_deref() {
                Some(mapping) if receiver_binds_first_formal => {
                    formal_parameter_count.is_some_and(|formal_count| {
                        brokk_bifrost_analysis::analyzer::semantic_model::receiver_first_alias_supported(binding.actual_locator(), binding.formal_locator(), mapping)
                            && mapped_summary_uses_supported_transfer_ports(
                                summary,
                                formal_count,
                                mapping,
                            )
                    })
                }
                None if receiver_binds_first_formal => false,
                Some(mapping) => formal_parameter_count.is_some_and(|formal_count| {
                    brokk_bifrost_analysis::analyzer::semantic_model::summary_call_shape_alias_supported(binding.actual_locator(), binding.formal_locator(), Some(mapping))
                        && (brokk_bifrost_analysis::analyzer::semantic_model::is_identity_actual_to_formal_mapping(mapping)
                            || mapped_summary_uses_supported_transfer_ports(
                                summary,
                                formal_count,
                                mapping,
                            ))
                }),
                None => brokk_bifrost_analysis::analyzer::semantic_model::summary_call_shape_alias_supported(binding.actual_locator(), binding.formal_locator(), None),
            };
            if !valid_alias
                || origin.model().as_str() != binding.model_id()
                || origin.content().digest() != binding.content()
                || origin.contract_version() != binding.contract_version()
                || origin.covers_overrides() != binding.covers_overrides()
                || internal != ExternalSummaryTarget::from_summary(summary)
            {
                return Err(ExternalSummarySetError::InvalidTargetAlias);
            }
            authorizations.push(ExternalSummaryCallAuthorization {
                call,
                target: actual,
                slot,
                summary_index: u32::try_from(index)
                    .map_err(|_| ExternalSummarySetError::AmbiguousTarget)?,
                actual_to_formal,
                receiver_binds_first_formal,
                authority: if binding.possible_runtime_target {
                    ExternalSummaryShapeAuthority::PossibleRuntimeTarget
                } else {
                    ExternalSummaryShapeAuthority::ResolverValidated
                },
            });
        }
        let mut referenced = vec![false; unmaterialized_summaries.len()];
        for auth in &authorizations {
            referenced[auth.summary_index as usize] = true;
        }
        let mut remap = vec![0u32; referenced.len()];
        let mut unique = Vec::new();
        for (index, summary) in unmaterialized_summaries.into_iter().enumerate() {
            if referenced[index] {
                remap[index] = u32::try_from(unique.len())
                    .map_err(|_| ExternalSummarySetError::AmbiguousTarget)?;
                unique.push(summary);
            }
        }
        for auth in &mut authorizations {
            auth.summary_index = remap[auth.summary_index as usize];
        }
        authorizations
            .sort_unstable_by(|a, b| (a.call, &a.target, a.slot).cmp(&(b.call, &b.target, b.slot)));
        if authorizations.windows(2).any(|pair| {
            (pair[0].call, &pair[0].target, pair[0].slot)
                == (pair[1].call, &pair[1].target, pair[1].slot)
                && pair[0] != pair[1]
        }) {
            return Err(ExternalSummarySetError::AmbiguousTarget);
        }
        authorizations.dedup();
        let mut set = Self::try_new_entries(entries, compatibility)?;
        if !authorizations.is_empty() {
            let mut bytes = set.fingerprint.as_bytes().to_vec();
            bytes.extend_from_slice(b"bifrost-external-summary-call-authorizations/v1\0");
            for summary in &unique {
                bytes.extend_from_slice(summary.key().fingerprint().as_bytes());
            }
            for auth in &authorizations {
                bytes.extend_from_slice(auth.call.digest().as_bytes());
                bytes.extend_from_slice(auth.target.stable_fingerprint().as_bytes());
                bytes.push(match auth.slot {
                    ExternalSummaryCallSlot::Declared => 0,
                    ExternalSummaryCallSlot::Executed => 1,
                });
                bytes.extend_from_slice(&auth.summary_index.to_le_bytes());
                push_call_shape_fingerprint(
                    &mut bytes,
                    ExternalSummaryCallShape {
                        actual_to_formal: auth.actual_to_formal.as_deref(),
                        receiver_binds_first_formal: auth.receiver_binds_first_formal,
                        authority: auth.authority,
                    },
                );
            }
            set.fingerprint = ExternalSummarySetFingerprint::hash_bytes(bytes);
        }
        set.unmaterialized_summaries = unique.into_boxed_slice();
        set.call_authorizations = authorizations.into_boxed_slice();
        Ok(set)
    }

    fn try_new_entries(
        mut entries: Vec<ExternalSummaryEntry>,
        compatibility: ExternalSummaryCompatibilityKey,
    ) -> Result<Self, ExternalSummarySetError> {
        for ExternalSummaryEntry { summary, .. } in &entries {
            if !matches!(summary.origin(), SummaryOrigin::External(_)) {
                return Err(ExternalSummarySetError::InferredSummary);
            }
            if !compatibility.matches_key(summary.key()) {
                return Err(ExternalSummarySetError::IncompatibleSummary);
            }
        }
        {
            let mut by_key = entries.iter().collect::<Vec<_>>();
            by_key.sort_unstable_by(|left, right| left.summary.key().cmp(right.summary.key()));
            if by_key.windows(2).any(|pair| {
                pair[0].summary.key() == pair[1].summary.key() && pair[0].summary != pair[1].summary
            }) {
                return Err(ExternalSummarySetError::InconsistentSummaryKey);
            }
        }
        entries.sort_unstable_by(|left, right| {
            left.target
                .cmp(&right.target)
                .then_with(|| left.summary.key().cmp(right.summary.key()))
        });
        if entries
            .windows(2)
            .any(|pair| pair[0].target == pair[1].target)
        {
            return Err(ExternalSummarySetError::AmbiguousTarget);
        }

        let has_aliases = entries.iter().any(
            |ExternalSummaryEntry {
                 target,
                 summary,
                 actual_to_formal: mapping,
                 authority,
                 ..
             }| {
                *target != ExternalSummaryTarget::from_summary(summary)
                    || mapping.is_some()
                    || matches!(
                        authority,
                        ExternalSummaryShapeAuthority::ResolverValidated
                            | ExternalSummaryShapeAuthority::PossibleRuntimeTarget
                    )
            },
        );
        let mut bytes = Vec::with_capacity(48usize.saturating_add(entries.len() * 64));
        if has_aliases {
            bytes.extend_from_slice(b"bifrost-external-summary-set/target-bound-v1\0");
            for ExternalSummaryEntry {
                target,
                summary,
                actual_to_formal: mapping,
                receiver_binds_first_formal,
                authority,
            } in &entries
            {
                bytes.extend_from_slice(target.stable_fingerprint().as_bytes());
                bytes.extend_from_slice(summary.key().fingerprint().as_bytes());
                push_call_shape_fingerprint(
                    &mut bytes,
                    ExternalSummaryCallShape {
                        actual_to_formal: mapping.as_deref(),
                        receiver_binds_first_formal: *receiver_binds_first_formal,
                        authority: *authority,
                    },
                );
            }
        } else {
            // Preserve the established fingerprint of ordinary one-target-per-
            // summary sets. Only an actual alias mapping rotates the domain.
            bytes.extend_from_slice(b"bifrost-external-summary-set/v1\0");
            for ExternalSummaryEntry { summary, .. } in &entries {
                bytes.extend_from_slice(summary.key().fingerprint().as_bytes());
            }
        }
        Ok(Self {
            receiver_adjustments: Box::default(),
            entries: entries.into_boxed_slice(),
            unmaterialized_summaries: Box::default(),
            call_authorizations: Box::default(),
            fingerprint: ExternalSummarySetFingerprint::hash_bytes(bytes),
            compatibility: Some(compatibility),
        })
    }

    pub fn with_receiver_adjustments(
        mut self,
        mut chains: Vec<(
            StableDigest,
            Box<[brokk_bifrost_analysis::analyzer::semantic_model::ReceiverAdjustment]>,
        )>,
    ) -> Result<Self, ExternalSummarySetError> {
        chains.sort_unstable_by_key(|(call, _)| *call);
        if chains
            .windows(2)
            .any(|pair| pair[0].0 == pair[1].0 && pair[0].1 != pair[1].1)
        {
            return Err(ExternalSummarySetError::AmbiguousTarget);
        }
        chains.dedup();
        if !chains.is_empty() {
            let mut bytes = self.fingerprint.as_bytes().to_vec();
            for (call, chain) in &chains {
                bytes.extend_from_slice(call.as_bytes());
                bytes.extend_from_slice(&(chain.len() as u64).to_le_bytes());
                for step in chain.iter() {
                    bytes.extend_from_slice(step.fingerprint().as_bytes());
                    let Some(summary) = self.summary_for(&step.summary_locator()) else {
                        return Err(ExternalSummarySetError::InvalidTargetAlias);
                    };
                    let SummaryOrigin::External(origin) = summary.origin() else {
                        return Err(ExternalSummarySetError::InvalidTargetAlias);
                    };
                    if !summary.completeness().is_complete()
                        || !step.matches_origin(
                            origin.model().as_str(),
                            &origin.content().to_string(),
                            origin.contract_version(),
                        )
                    {
                        return Err(ExternalSummarySetError::InvalidTargetAlias);
                    }
                }
            }
            self.fingerprint = ExternalSummarySetFingerprint::hash_bytes(bytes);
            self.receiver_adjustments = chains.into_boxed_slice();
        }
        Ok(self)
    }

    pub fn receiver_adjustments_for_call(
        &self,
        call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
    ) -> &[brokk_bifrost_analysis::analyzer::semantic_model::ReceiverAdjustment] {
        let key =
            brokk_bifrost_analysis::analyzer::semantic_model::receiver_adjustment_call_identity(
                call,
            );
        self.receiver_adjustments
            .binary_search_by_key(&key, |(call, _)| *call)
            .ok()
            .map_or(&[], |index| &self.receiver_adjustments[index].1)
    }

    /// The summary that closes one dispatch boundary, with its
    /// actual-to-formal mapping. A deferred boundary is never closed by a
    /// summary.
    pub fn summary_for_boundary(
        &self,
        boundary: &DispatchBoundaryKind,
    ) -> Option<(&SemanticProcedureSummary, ExternalSummaryCallShape<'_>)> {
        if matches!(boundary, DispatchBoundaryKind::Deferred { .. }) {
            return None;
        }
        self.summary_and_actual_to_formal_for(boundary.target_locator()?)
    }

    pub fn summary_for(&self, locator: &SemanticLocator) -> Option<&SemanticProcedureSummary> {
        self.summary_and_actual_to_formal_for(locator)
            .map(|(summary, _)| summary)
    }

    pub fn summary_and_actual_to_formal_for(
        &self,
        locator: &SemanticLocator,
    ) -> Option<(&SemanticProcedureSummary, ExternalSummaryCallShape<'_>)> {
        if locator.role() != SemanticRole::Procedure
            || is_unmaterialized_external_artifact_locator(locator)
        {
            return None;
        }
        self.entries
            .binary_search_by(|entry| entry.target.compare_locator(locator))
            .ok()
            .map(|index| {
                let entry = &self.entries[index];
                (
                    &entry.summary,
                    ExternalSummaryCallShape {
                        actual_to_formal: entry.actual_to_formal.as_deref(),
                        receiver_binds_first_formal: entry.receiver_binds_first_formal,
                        authority: entry.authority,
                    },
                )
            })
    }

    pub fn summary_for_call_boundary(
        &self,
        call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        boundary: &DispatchBoundaryKind,
    ) -> Option<(&SemanticProcedureSummary, ExternalSummaryCallShape<'_>)> {
        if matches!(boundary, DispatchBoundaryKind::Deferred { .. }) {
            return None;
        }
        self.summary_for_call_target(
            call,
            ExternalSummaryCallSlot::Declared,
            boundary.target_locator()?,
        )
    }

    pub fn summary_for_call_target(
        &self,
        call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        slot: ExternalSummaryCallSlot,
        locator: &SemanticLocator,
    ) -> Option<(&SemanticProcedureSummary, ExternalSummaryCallShape<'_>)> {
        self.summary_for_call_identity_target(
            ExternalSummaryCallIdentity::for_call(call),
            slot,
            locator,
        )
    }

    pub fn summary_for_call_identity_target(
        &self,
        call: ExternalSummaryCallIdentity,
        slot: ExternalSummaryCallSlot,
        locator: &SemanticLocator,
    ) -> Option<(&SemanticProcedureSummary, ExternalSummaryCallShape<'_>)> {
        if locator.role() != SemanticRole::Procedure {
            return None;
        }
        let index = self.call_authorizations.binary_search_by(|auth| {
            auth.call
                .cmp(&call)
                .then_with(|| auth.target.compare_locator(locator))
                .then_with(|| auth.slot.cmp(&slot))
        });
        match index {
            Ok(index) => {
                let auth = &self.call_authorizations[index];
                Some((
                    &self.unmaterialized_summaries[auth.summary_index as usize],
                    ExternalSummaryCallShape {
                        actual_to_formal: auth.actual_to_formal.as_deref(),
                        receiver_binds_first_formal: auth.receiver_binds_first_formal,
                        authority: auth.authority,
                    },
                ))
            }
            Err(_) => self.summary_and_actual_to_formal_for(locator),
        }
    }

    pub fn fingerprint_for_call_target(
        &self,
        call: &brokk_bifrost_analysis::analyzer::semantic::CallSiteHandle,
        slot: ExternalSummaryCallSlot,
        locator: &SemanticLocator,
    ) -> Option<ExternalSummarySetFingerprint> {
        self.fingerprint_for_call_identity_target(
            ExternalSummaryCallIdentity::for_call(call),
            slot,
            locator,
        )
    }

    pub fn fingerprint_for_call_identity_target(
        &self,
        call: ExternalSummaryCallIdentity,
        slot: ExternalSummaryCallSlot,
        locator: &SemanticLocator,
    ) -> Option<ExternalSummarySetFingerprint> {
        self.summary_for_call_identity_target(call, slot, locator)
            .map(|(summary, shape)| {
                let mut bytes = b"bifrost.external-summary.call-target-fingerprint.v1\0".to_vec();
                bytes.extend_from_slice(call.digest().as_bytes());
                bytes.push(match slot {
                    ExternalSummaryCallSlot::Declared => 0,
                    ExternalSummaryCallSlot::Executed => 1,
                });
                bytes.extend_from_slice(
                    summary_binding_fingerprint(summary.key().fingerprint(), shape).as_bytes(),
                );
                ExternalSummarySetFingerprint::hash_bytes(bytes)
            })
    }

    pub fn all_summaries(&self) -> impl Iterator<Item = &SemanticProcedureSummary> {
        self.entries
            .iter()
            .map(|entry| &entry.summary)
            .chain(self.unmaterialized_summaries.iter())
    }

    pub fn entries(
        &self,
    ) -> impl ExactSizeIterator<Item = (&ExternalSummaryTarget, &SemanticProcedureSummary)> {
        self.entries
            .iter()
            .map(|entry| (&entry.target, &entry.summary))
    }

    pub const fn fingerprint(&self) -> ExternalSummarySetFingerprint {
        self.fingerprint
    }

    pub const fn compatibility(&self) -> Option<ExternalSummaryCompatibilityKey> {
        self.compatibility
    }

    pub fn fingerprint_for(
        &self,
        locator: &SemanticLocator,
    ) -> Option<ExternalSummarySetFingerprint> {
        self.summary_and_actual_to_formal_for(locator)
            .map(|(summary, shape)| summary_binding_fingerprint(summary.key().fingerprint(), shape))
    }

    /// Conservative retained heap estimate for the set's boxed entries and
    /// their owned target and summary metadata.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        let adjustment_bytes = size_of_val(self.receiver_adjustments.as_ref())
            + self
                .receiver_adjustments
                .iter()
                .map(|(_, steps)| {
                    size_of_val(steps.as_ref())
                        + steps
                            .iter()
                            .map(|step| step.retained_heap_bytes())
                            .sum::<usize>()
                })
                .sum::<usize>();
        adjustment_bytes
            .saturating_add(size_of_val(self.unmaterialized_summaries.as_ref()))
            .saturating_add(
                self.unmaterialized_summaries
                    .iter()
                    .map(|summary| {
                        summary
                            .retained_bytes()
                            .saturating_sub(size_of::<SemanticProcedureSummary>())
                    })
                    .sum::<usize>(),
            )
            .saturating_add(size_of_val(self.call_authorizations.as_ref()))
            .saturating_add(
                self.call_authorizations
                    .iter()
                    .map(|auth| {
                        auth.target
                            .path
                            .as_str()
                            .len()
                            .saturating_add(declaration_locator_heap_bytes(
                                &auth.target.declaration,
                            ))
                            .saturating_add(
                                auth.actual_to_formal
                                    .as_ref()
                                    .map_or(0, |mapping| size_of_val(mapping.as_ref())),
                            )
                    })
                    .sum::<usize>(),
            )
            .saturating_add(size_of_val(self.entries.as_ref()))
            .saturating_add(
                self.entries
                    .iter()
                    .map(
                        |ExternalSummaryEntry {
                             target,
                             summary,
                             actual_to_formal: mapping,
                             ..
                         }| {
                            target
                                .path
                                .as_str()
                                .len()
                                .saturating_add(declaration_locator_heap_bytes(&target.declaration))
                                .saturating_add(
                                    mapping
                                        .as_ref()
                                        .map_or(0, |mapping| size_of_val(mapping.as_ref())),
                                )
                                .saturating_add(
                                    summary
                                        .retained_bytes()
                                        .saturating_sub(size_of::<SemanticProcedureSummary>()),
                                )
                        },
                    )
                    .fold(0_usize, usize::saturating_add),
            )
    }
}

/// A curated, selector-bound call model using the same stable ports and
/// evidence relation as reusable procedure summaries.
///
/// Analysis adapters bind this model to a live call site after evaluating a
/// policy or model-pack selector. Keeping selector evaluation outside this
/// neutral type lets RQLP, indexed libraries, and future built-ins share one
/// transfer representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CuratedCallModel {
    model: ExternalSummaryModelId,
    content: ExternalSummaryContentHash,
    fingerprint: CuratedCallModelFingerprint,
    transfers: Box<[SummaryTransfer]>,
    effects: Box<[SummaryEffect]>,
}

impl CuratedCallModel {
    pub fn try_new(
        model: ExternalSummaryModelId,
        content: ExternalSummaryContentHash,
        transfers: Vec<SummaryTransfer>,
    ) -> Result<Self, SummaryValidationError> {
        Self::try_new_with_effects(model, content, transfers, Vec::new())
    }

    /// Build a curated model that also carries transfer-seam effects, such as
    /// the `Sanitize` label removals a policy-declared external model uses for
    /// label-selective propagation and explicit no-flow declarations. The
    /// `content` hash is the producer's commitment to the complete semantic
    /// content, effects included; two models with different effects must not
    /// share one content hash.
    pub fn try_new_with_effects(
        model: ExternalSummaryModelId,
        content: ExternalSummaryContentHash,
        transfers: Vec<SummaryTransfer>,
        effects: Vec<SummaryEffect>,
    ) -> Result<Self, SummaryValidationError> {
        if transfers.len() > MAX_SUMMARY_TRANSFERS {
            return Err(SummaryValidationError::TooManyTransfers {
                actual: transfers.len(),
                limit: MAX_SUMMARY_TRANSFERS,
            });
        }
        let transfers = canonicalize_transfers(transfers)?;
        let mut bytes = Vec::with_capacity(96usize.saturating_add(model.as_str().len()));
        bytes.extend_from_slice(b"bifrost-curated-call-model/v1\0");
        bytes.extend_from_slice(model.as_str().as_bytes());
        bytes.extend_from_slice(content.as_bytes());
        Ok(Self {
            model,
            content,
            fingerprint: CuratedCallModelFingerprint::hash_bytes(bytes),
            transfers,
            effects: effects.into_boxed_slice(),
        })
    }

    pub const fn content(&self) -> ExternalSummaryContentHash {
        self.content
    }

    pub const fn fingerprint(&self) -> CuratedCallModelFingerprint {
        self.fingerprint
    }

    pub fn transfers(&self) -> &[SummaryTransfer] {
        &self.transfers
    }

    pub fn effects(&self) -> &[SummaryEffect] {
        &self.effects
    }

    /// Whether every transfer the model states is proven and complete, so the
    /// model is the call's whole behavior at the derived tier (#3757).
    pub fn is_proven_complete(&self) -> bool {
        self.transfers.iter().all(|transfer| {
            transfer
                .evidence()
                .alternatives()
                .iter()
                .any(|alternative| {
                    alternative.quality().is_proven() && alternative.quality().is_complete()
                })
        })
    }

    /// Conservative retained heap estimate for the model identifier and
    /// transfer evidence and effect payloads owned by this model.
    #[doc(hidden)]
    pub fn retained_heap_bytes(&self) -> usize {
        self.model.as_str().len().saturating_add(
            size_of_val(self.transfers())
                .saturating_add(
                    self.transfers
                        .iter()
                        .map(|transfer| evidence_heap_bytes(transfer.evidence()))
                        .fold(0_usize, usize::saturating_add),
                )
                .saturating_add(size_of_val(self.effects()))
                .saturating_add(
                    self.effects
                        .iter()
                        .map(effect_heap_bytes)
                        .fold(0_usize, usize::saturating_add),
                ),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalSummarySetError {
    InferredSummary,
    IncompatibleSummary,
    InvalidTargetAlias,
    InconsistentSummaryKey,
    AmbiguousTarget,
}

impl fmt::Display for ExternalSummarySetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InferredSummary => "external summary sets cannot contain inferred summaries",
            Self::IncompatibleSummary => {
                "external summary sets require one compatible summary family"
            }
            Self::InvalidTargetAlias => {
                "external summary aliases require one synthetic unmaterialized call shape"
            }
            Self::InconsistentSummaryKey => {
                "one external summary key cannot carry different summary bodies"
            }
            Self::AmbiguousTarget => {
                "external summary sets require exactly one summary per structured target"
            }
        })
    }
}

impl std::error::Error for ExternalSummarySetError {}

/// Explicit connection from one relation's normal output to the next input.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SummaryBoundaryBinding {
    output: SummaryPort,
    input: SummaryPort,
}

impl SummaryBoundaryBinding {
    pub fn try_new(
        output: SummaryPort,
        input: SummaryPort,
    ) -> Result<Self, SummaryValidationError> {
        if output == SummaryPort::ExceptionalReturn {
            return Err(SummaryValidationError::InvalidBoundaryOutputPort);
        }
        if input.is_return() {
            return Err(SummaryValidationError::InvalidBoundaryInputPort);
        }
        Ok(Self { output, input })
    }

    pub fn output(&self) -> &SummaryPort {
        &self.output
    }

    pub fn input(&self) -> &SummaryPort {
        &self.input
    }
}

/// Canonical finite map required to compose two stable boundary relations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryBoundaryMap(Box<[SummaryBoundaryBinding]>);

impl SummaryBoundaryMap {
    pub fn try_new(
        mut bindings: Vec<SummaryBoundaryBinding>,
    ) -> Result<Self, SummaryValidationError> {
        bindings.sort_unstable();
        bindings.dedup();
        if bindings.is_empty() {
            return Err(SummaryValidationError::EmptyBoundaryMap);
        }
        if bindings.len() > MAX_SUMMARY_BOUNDARY_BINDINGS {
            return Err(SummaryValidationError::TooManyBoundaryBindings {
                actual: bindings.len(),
                limit: MAX_SUMMARY_BOUNDARY_BINDINGS,
            });
        }
        Ok(Self(bindings.into_boxed_slice()))
    }

    pub fn bindings(&self) -> &[SummaryBoundaryBinding] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SummaryPortSubstitutionError {
    Unbound,
    Ambiguous,
}

impl SummaryPortSubstitutionError {
    const fn protocol(self) -> &'static str {
        match self {
            Self::Unbound => "unbound-summary-concurrency-port",
            Self::Ambiguous => "ambiguous-summary-concurrency-port",
        }
    }
}

fn substitute_composed_concurrency_effect(
    key: &SummaryEffectKey,
    boundaries: &SummaryBoundaryMap,
) -> SummaryEffectKey {
    let SummaryEffectKey::Concurrency(effect) = key else {
        return key.clone();
    };
    let kind = match substitute_concurrency_effect_kind(effect.kind(), boundaries) {
        Ok(kind) => kind,
        Err(error) => SummaryConcurrencyEffectKind::Unsupported {
            protocol: error.protocol().into(),
        },
    };
    SummaryEffectKey::Concurrency(SummaryConcurrencyEffect::new(
        effect.event(),
        kind,
        effect.execution(),
        effect.witness(),
    ))
}

fn substitute_concurrency_effect_kind(
    kind: &SummaryConcurrencyEffectKind,
    boundaries: &SummaryBoundaryMap,
) -> Result<SummaryConcurrencyEffectKind, SummaryPortSubstitutionError> {
    let path = |path| substitute_concurrency_access_path(path, boundaries);
    let port = |port| substitute_concurrency_port(port, boundaries);
    Ok(match kind {
        SummaryConcurrencyEffectKind::Unsupported { protocol } => {
            SummaryConcurrencyEffectKind::Unsupported {
                protocol: protocol.clone(),
            }
        }
        SummaryConcurrencyEffectKind::Access {
            location,
            mode,
            must_hold,
        } => SummaryConcurrencyEffectKind::Access {
            location: path(location)?,
            mode: *mode,
            must_hold: must_hold
                .iter()
                .map(|requirement| {
                    Ok(SummaryConcurrencyLockRequirement::new(
                        path(requirement.lock())?,
                        requirement.mode(),
                    ))
                })
                .collect::<Result<Vec<_>, SummaryPortSubstitutionError>>()?
                .into_boxed_slice(),
        },
        SummaryConcurrencyEffectKind::Allocation { location } => {
            SummaryConcurrencyEffectKind::Allocation {
                location: path(location)?,
            }
        }
        SummaryConcurrencyEffectKind::Alias { source, target } => {
            SummaryConcurrencyEffectKind::Alias {
                source: path(source)?,
                target: path(target)?,
            }
        }
        SummaryConcurrencyEffectKind::TaskSpawn {
            callable,
            target_coverage,
            group,
            condition,
            timer,
        } => SummaryConcurrencyEffectKind::TaskSpawn {
            callable: match callable {
                SummaryConcurrencyCallable::Boundary(boundary) => {
                    SummaryConcurrencyCallable::Boundary(port(boundary)?)
                }
                SummaryConcurrencyCallable::SourceArgument(ordinal) => {
                    SummaryConcurrencyCallable::SourceArgument(*ordinal)
                }
            },
            target_coverage: *target_coverage,
            condition: *condition,
            group: group
                .as_ref()
                .map(|group| {
                    Ok(SummaryConcurrencyTaskGroup {
                        location: path(&group.location)?,
                        identity: group.identity,
                    })
                })
                .transpose()?,
            timer: timer.as_ref().map(path).transpose()?,
        },
        SummaryConcurrencyEffectKind::TaskJoin { group } => {
            SummaryConcurrencyEffectKind::TaskJoin {
                group: SummaryConcurrencyTaskGroup {
                    location: path(&group.location)?,
                    identity: group.identity,
                },
            }
        }
        SummaryConcurrencyEffectKind::OnceDo {
            once,
            identity,
            callable,
            target_coverage,
        } => SummaryConcurrencyEffectKind::OnceDo {
            once: path(once)?,
            identity: *identity,
            callable: match callable {
                SummaryConcurrencyCallable::Boundary(boundary) => {
                    SummaryConcurrencyCallable::Boundary(port(boundary)?)
                }
                SummaryConcurrencyCallable::SourceArgument(ordinal) => {
                    SummaryConcurrencyCallable::SourceArgument(*ordinal)
                }
            },
            target_coverage: *target_coverage,
        },
        SummaryConcurrencyEffectKind::SubtestRun {
            callable,
            target_coverage,
            group,
        } => SummaryConcurrencyEffectKind::SubtestRun {
            callable: match callable {
                SummaryConcurrencyCallable::Boundary(boundary) => {
                    SummaryConcurrencyCallable::Boundary(port(boundary)?)
                }
                SummaryConcurrencyCallable::SourceArgument(ordinal) => {
                    SummaryConcurrencyCallable::SourceArgument(*ordinal)
                }
            },
            target_coverage: *target_coverage,
            group: SummaryConcurrencyTaskGroup {
                location: path(&group.location)?,
                identity: group.identity,
            },
        },
        SummaryConcurrencyEffectKind::SubtestParallel { receiver, identity } => {
            SummaryConcurrencyEffectKind::SubtestParallel {
                receiver: path(receiver)?,
                identity: *identity,
            }
        }
        SummaryConcurrencyEffectKind::SubtestCleanup {
            callable,
            target_coverage,
            group,
        } => SummaryConcurrencyEffectKind::SubtestCleanup {
            callable: match callable {
                SummaryConcurrencyCallable::Boundary(boundary) => {
                    SummaryConcurrencyCallable::Boundary(port(boundary)?)
                }
                SummaryConcurrencyCallable::SourceArgument(ordinal) => {
                    SummaryConcurrencyCallable::SourceArgument(*ordinal)
                }
            },
            target_coverage: *target_coverage,
            group: SummaryConcurrencyTaskGroup {
                location: path(&group.location)?,
                identity: group.identity,
            },
        },
        SummaryConcurrencyEffectKind::ModeledCall { effect_count } => {
            SummaryConcurrencyEffectKind::ModeledCall {
                effect_count: *effect_count,
            }
        }
        SummaryConcurrencyEffectKind::Lock {
            lock,
            identity,
            operation,
            mode,
            acquisition,
        } => SummaryConcurrencyEffectKind::Lock {
            lock: path(lock)?,
            identity: *identity,
            operation: *operation,
            mode: *mode,
            acquisition: *acquisition,
        },
        SummaryConcurrencyEffectKind::Synchronize { subject, operation } => {
            SummaryConcurrencyEffectKind::Synchronize {
                subject: path(subject)?,
                operation: *operation,
            }
        }
        SummaryConcurrencyEffectKind::ChannelClose {
            channel,
            identity,
            fresh,
        } => SummaryConcurrencyEffectKind::ChannelClose {
            channel: path(channel)?,
            identity: *identity,
            fresh: *fresh,
        },
        SummaryConcurrencyEffectKind::ChannelCloseAsync {
            channel,
            identity,
            fresh,
        } => SummaryConcurrencyEffectKind::ChannelCloseAsync {
            channel: path(channel)?,
            identity: *identity,
            fresh: *fresh,
        },
        SummaryConcurrencyEffectKind::ChannelClosePropagate {
            source,
            target,
            target_fresh,
        } => SummaryConcurrencyEffectKind::ChannelClosePropagate {
            source: path(source)?,
            target: path(target)?,
            target_fresh: *target_fresh,
        },
        SummaryConcurrencyEffectKind::WaitGroupAdd {
            group,
            identity,
            delta,
        } => SummaryConcurrencyEffectKind::WaitGroupAdd {
            group: path(group)?,
            identity: *identity,
            delta: match delta {
                SummaryConcurrencyInteger::Port(input) => {
                    SummaryConcurrencyInteger::Port(port(input)?)
                }
                SummaryConcurrencyInteger::Constant(value) => {
                    SummaryConcurrencyInteger::Constant(*value)
                }
                SummaryConcurrencyInteger::Unknown => SummaryConcurrencyInteger::Unknown,
            },
        },
        SummaryConcurrencyEffectKind::WaitGroupDone { group, identity } => {
            SummaryConcurrencyEffectKind::WaitGroupDone {
                group: path(group)?,
                identity: *identity,
            }
        }
        SummaryConcurrencyEffectKind::WaitGroupWait { group, identity } => {
            SummaryConcurrencyEffectKind::WaitGroupWait {
                group: path(group)?,
                identity: *identity,
            }
        }
        SummaryConcurrencyEffectKind::Atomic {
            location,
            operation,
        } => SummaryConcurrencyEffectKind::Atomic {
            location: path(location)?,
            operation: *operation,
        },
        SummaryConcurrencyEffectKind::Publish { value, destination } => {
            SummaryConcurrencyEffectKind::Publish {
                value: path(value)?,
                destination: path(destination)?,
            }
        }
        SummaryConcurrencyEffectKind::Unpublished { value } => {
            SummaryConcurrencyEffectKind::Unpublished {
                value: path(value)?,
            }
        }
        SummaryConcurrencyEffectKind::Escape { value } => SummaryConcurrencyEffectKind::Escape {
            value: path(value)?,
        },
        SummaryConcurrencyEffectKind::OwnershipTransfer { value, destination } => {
            SummaryConcurrencyEffectKind::OwnershipTransfer {
                value: path(value)?,
                destination: path(destination)?,
            }
        }
        SummaryConcurrencyEffectKind::CondBind { condition, lock } => {
            SummaryConcurrencyEffectKind::CondBind {
                condition: path(condition)?,
                lock: path(lock)?,
            }
        }
        SummaryConcurrencyEffectKind::CondWait { condition } => {
            SummaryConcurrencyEffectKind::CondWait {
                condition: path(condition)?,
            }
        }
        SummaryConcurrencyEffectKind::CondNotify { condition, waiters } => {
            SummaryConcurrencyEffectKind::CondNotify {
                condition: path(condition)?,
                waiters: *waiters,
            }
        }
        SummaryConcurrencyEffectKind::SyncMap {
            map,
            identity,
            key,
            operation,
        } => SummaryConcurrencyEffectKind::SyncMap {
            map: path(map)?,
            identity: *identity,
            key: key.as_ref().map(path).transpose()?,
            operation: *operation,
        },
        SummaryConcurrencyEffectKind::TimerStop { timer, identity } => {
            SummaryConcurrencyEffectKind::TimerStop {
                timer: path(timer)?,
                identity: *identity,
            }
        }
        SummaryConcurrencyEffectKind::TimerReset { timer, identity } => {
            SummaryConcurrencyEffectKind::TimerReset {
                timer: path(timer)?,
                identity: *identity,
            }
        }
    })
}

fn substitute_concurrency_access_path(
    path: &SummaryConcurrencyAccessPath,
    boundaries: &SummaryBoundaryMap,
) -> Result<SummaryConcurrencyAccessPath, SummaryPortSubstitutionError> {
    let root = substitute_concurrency_port(path.root(), boundaries)?;
    let selectors = path
        .selectors()
        .iter()
        .map(|selector| match selector {
            SummaryConcurrencyAccessSelector::Index(port) => {
                Ok(SummaryConcurrencyAccessSelector::Index(
                    substitute_concurrency_port(port, boundaries)?,
                ))
            }
            _ => Ok(selector.clone()),
        })
        .collect::<Result<Vec<_>, SummaryPortSubstitutionError>>()?;
    Ok(SummaryConcurrencyAccessPath::new(root, selectors))
}

fn substitute_concurrency_port(
    port: &SummaryPort,
    boundaries: &SummaryBoundaryMap,
) -> Result<SummaryPort, SummaryPortSubstitutionError> {
    if matches!(
        port,
        SummaryPort::NormalReturn
            | SummaryPort::IndexedNormalReturn(_)
            | SummaryPort::ExceptionalReturn
            | SummaryPort::Heap(_)
    ) {
        return Ok(port.clone());
    }
    let mut outputs = boundaries
        .bindings()
        .iter()
        .filter(|binding| binding.input() == port)
        .map(SummaryBoundaryBinding::output);
    let output = outputs
        .next()
        .ok_or(SummaryPortSubstitutionError::Unbound)?;
    if outputs.next().is_some() {
        return Err(SummaryPortSubstitutionError::Ambiguous);
    }
    Ok(output.clone())
}

/// Compose two canonical relations using only explicitly supplied bindings.
///
/// Exceptional exits from `first` remain exits of the composition. Normal
/// exits continue only when `boundaries` maps them to an input in `second`.
fn compose_summary_transfers(
    first: &[SummaryTransfer],
    second: &[SummaryTransfer],
    boundaries: &SummaryBoundaryMap,
) -> Result<(Box<[SummaryTransfer]>, Option<SummaryEvidence>), SummaryCompositionError> {
    if first.len() > MAX_SUMMARY_TRANSFERS || second.len() > MAX_SUMMARY_TRANSFERS {
        return Err(SummaryCompositionError::TooManyComposedTransfers {
            limit: MAX_SUMMARY_TRANSFERS,
        });
    }
    let ProductiveContinuations {
        rows: continuations,
        invocation_outputs,
        mut work,
    } = productive_continuations(second, boundaries)?;
    let mut composed: HashMap<(SummaryPort, SummaryExit), (SummaryEvidence, bool)> =
        map_with_capacity(first.len().min(MAX_SUMMARY_TRANSFERS));
    let mut invocation_evidence: Option<SummaryEvidence> = None;
    for left in first {
        if left.exit.kind == SummaryExitKind::Exceptional {
            work = checked_composition_work(work, 1)?;
            insert_composed_transfer(&mut composed, left.clone())?;
            continue;
        }
        if invocation_outputs.contains(&left.exit.port) {
            invocation_evidence = Some(match invocation_evidence {
                Some(existing) => existing
                    .join(&left.evidence)
                    .map_err(SummaryCompositionError::InvalidResult)?,
                None => left.evidence.clone(),
            });
        }
        let Some(rows) = continuations.get(&left.exit.port) else {
            continue;
        };
        work = checked_composition_work(work, rows.len())?;
        for right in rows {
            let mut transfer = SummaryTransfer::try_new(
                left.input.clone(),
                right.exit.clone(),
                left.evidence
                    .conjoin(&right.evidence)
                    .map_err(SummaryCompositionError::InvalidResult)?,
            )
            .map_err(SummaryCompositionError::InvalidResult)?;
            transfer.preserves_member_contents =
                left.preserves_member_contents && right.preserves_member_contents;
            insert_composed_transfer(&mut composed, transfer)?;
        }
    }
    let rows = composed
        .into_iter()
        .map(
            |((input, exit), (evidence, preserves_member_contents))| SummaryTransfer {
                input,
                exit,
                evidence,
                preserves_member_contents,
            },
        )
        .collect();
    Ok((
        canonicalize_transfers(rows).map_err(SummaryCompositionError::InvalidResult)?,
        invocation_evidence,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryCompositionError {
    KeyMismatch,
    RecursiveGroupMismatch,
    DependencyMismatch,
    CompositionRootMismatch,
    RecursiveTopologyMismatch,
    OutputIdentityMismatch,
    IncompatibleSummaryFamilies,
    TooManyComposedTransfers { limit: usize },
    CompositionWorkExceeded { limit: usize },
    InvalidResult(SummaryValidationError),
}

impl fmt::Display for SummaryCompositionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMismatch => {
                formatter.write_str("cannot join summaries with different validity keys")
            }
            Self::RecursiveGroupMismatch => {
                formatter.write_str("cannot join summaries with different recursive groups")
            }
            Self::DependencyMismatch => {
                formatter.write_str("cannot join summaries with different dependency closures")
            }
            Self::CompositionRootMismatch => {
                formatter.write_str("cannot join summaries with different composition roots")
            }
            Self::RecursiveTopologyMismatch => {
                formatter.write_str("cannot join summaries with different recursive topology")
            }
            Self::OutputIdentityMismatch => {
                formatter.write_str("composed output must retain the first summary's identity")
            }
            Self::IncompatibleSummaryFamilies => formatter.write_str(
                "summary composition requires matching schema, semantics, context, and behavior",
            ),
            Self::TooManyComposedTransfers { limit } => write!(
                formatter,
                "summary composition exceeded the {limit}-transfer limit"
            ),
            Self::CompositionWorkExceeded { limit } => write!(
                formatter,
                "summary composition exceeded the {limit}-step work limit"
            ),
            Self::InvalidResult(error) => write!(formatter, "composed summary is invalid: {error}"),
        }
    }
}

impl std::error::Error for SummaryCompositionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidResult(error) => Some(error),
            _ => None,
        }
    }
}

fn canonicalize_reason_strings(
    reasons: Vec<String>,
) -> Result<Box<[Box<str>]>, SummaryValidationError> {
    if reasons.len() > MAX_SUMMARY_EVIDENCE_REASONS {
        return Err(SummaryValidationError::TooManyEvidenceReasons {
            actual: reasons.len(),
            limit: MAX_SUMMARY_EVIDENCE_REASONS,
        });
    }
    let mut reasons: Vec<Box<str>> = reasons.into_iter().map(String::into_boxed_str).collect();
    for reason in &reasons {
        validate_reason(reason)?;
    }
    reasons.sort_unstable();
    reasons.dedup();
    Ok(reasons.into_boxed_slice())
}

fn validate_reason(reason: &str) -> Result<(), SummaryValidationError> {
    if reason.is_empty() {
        return Err(SummaryValidationError::EmptyEvidenceReason);
    }
    if reason.len() > MAX_SUMMARY_REASON_BYTES {
        return Err(SummaryValidationError::EvidenceReasonTooLarge {
            actual: reason.len(),
            limit: MAX_SUMMARY_REASON_BYTES,
        });
    }
    Ok(())
}

fn merge_reason_slices(
    left: &[Box<str>],
    right: &[Box<str>],
) -> Result<Box<[Box<str>]>, SummaryValidationError> {
    let mut reasons = Vec::with_capacity(left.len().saturating_add(right.len()));
    reasons.extend_from_slice(left);
    reasons.extend_from_slice(right);
    reasons.sort_unstable();
    reasons.dedup();
    if reasons.len() > MAX_SUMMARY_EVIDENCE_REASONS {
        return Err(SummaryValidationError::TooManyEvidenceReasons {
            actual: reasons.len(),
            limit: MAX_SUMMARY_EVIDENCE_REASONS,
        });
    }
    Ok(reasons.into_boxed_slice())
}

fn quality_from_reasons(
    unproven_reasons: &[Box<str>],
    incomplete_reasons: &[Box<str>],
) -> PathQuality {
    match (unproven_reasons.is_empty(), incomplete_reasons.is_empty()) {
        (true, true) => PathQuality::PROVEN_COMPLETE,
        (true, false) => PathQuality::PROVEN_PARTIAL,
        (false, true) => PathQuality::UNPROVEN_COMPLETE,
        (false, false) => PathQuality::UNPROVEN_PARTIAL,
    }
}

fn canonicalize_evidence_alternatives(
    alternatives: Vec<SummaryEvidenceAlternative>,
) -> Result<Box<[SummaryEvidenceAlternative]>, SummaryValidationError> {
    let mut by_quality: [Option<SummaryEvidenceAlternative>; 4] = std::array::from_fn(|_| None);
    for alternative in alternatives {
        let slot = &mut by_quality[alternative.quality.ordinal()];
        if let Some(existing) = slot {
            existing.unproven_reasons =
                merge_reason_slices(&existing.unproven_reasons, &alternative.unproven_reasons)?;
            existing.incomplete_reasons = merge_reason_slices(
                &existing.incomplete_reasons,
                &alternative.incomplete_reasons,
            )?;
        } else {
            *slot = Some(alternative);
        }
    }

    let mut frontier = PathQualityFrontier::default();
    for alternative in by_quality.iter().flatten() {
        frontier.insert(alternative.quality);
    }
    let canonical = PathQuality::ALL
        .into_iter()
        .filter(|quality| frontier.contains(*quality))
        .filter_map(|quality| by_quality[quality.ordinal()].take())
        .collect::<Vec<_>>();
    debug_assert!(!canonical.is_empty());
    Ok(canonical.into_boxed_slice())
}

fn canonicalize_transfers(
    mut transfers: Vec<SummaryTransfer>,
) -> Result<Box<[SummaryTransfer]>, SummaryValidationError> {
    transfers.sort_unstable_by(|left, right| {
        (&left.input, &left.exit).cmp(&(&right.input, &right.exit))
    });
    let mut canonical: Vec<SummaryTransfer> = Vec::with_capacity(transfers.len());
    for transfer in transfers {
        match canonical.last_mut() {
            Some(existing)
                if existing.input == transfer.input && existing.exit == transfer.exit =>
            {
                existing.evidence = existing.evidence.join(&transfer.evidence)?;
                existing.preserves_member_contents &= transfer.preserves_member_contents;
            }
            _ => canonical.push(transfer),
        }
    }
    Ok(canonical.into_boxed_slice())
}

fn validate_raw_effect_reference_bound(
    effects: &[SummaryEffect],
) -> Result<(), SummaryValidationError> {
    let mut references = 0_usize;
    for effect in effects {
        references = references.saturating_add(effect_reference_count(effect.key()));
        if references > MAX_SUMMARY_EFFECT_REFERENCES {
            return Err(SummaryValidationError::TooManyEffectReferences {
                actual: references,
                limit: MAX_SUMMARY_EFFECT_REFERENCES,
            });
        }
    }
    Ok(())
}

fn canonicalize_effects(
    mut effects: Vec<SummaryEffect>,
) -> Result<Box<[SummaryEffect]>, SummaryValidationError> {
    for effect in &mut effects {
        if let SummaryEffectKey::AmbiguousCall { candidates, .. } = &mut effect.key {
            let mut normalized = candidates.to_vec();
            normalized.sort_unstable();
            normalized.dedup();
            if normalized.is_empty() {
                return Err(SummaryValidationError::EmptyAmbiguousCallees);
            }
            if normalized.len() > MAX_AMBIGUOUS_SUMMARY_CALLEES {
                return Err(SummaryValidationError::TooManyAmbiguousCallees {
                    actual: normalized.len(),
                    limit: MAX_AMBIGUOUS_SUMMARY_CALLEES,
                });
            }
            *candidates = normalized.into_boxed_slice();
        }
        if let SummaryEffectKey::Concurrency(SummaryConcurrencyEffect {
            kind: SummaryConcurrencyEffectKind::Access { must_hold, .. },
            ..
        }) = &mut effect.key
        {
            let mut normalized = must_hold.to_vec();
            normalized.sort_unstable();
            normalized.dedup();
            *must_hold = normalized.into_boxed_slice();
        }
    }
    effects.sort_unstable_by(|left, right| left.key.cmp(&right.key));
    let mut canonical: Vec<SummaryEffect> = Vec::with_capacity(effects.len());
    for effect in effects {
        match canonical.last_mut() {
            Some(existing) if existing.key == effect.key => {
                existing.evidence = existing.evidence.join(&effect.evidence)?;
            }
            _ => canonical.push(effect),
        }
    }
    let references = canonical
        .iter()
        .map(|effect| effect_reference_count(&effect.key))
        .fold(0_usize, usize::saturating_add);
    if references > MAX_SUMMARY_EFFECT_REFERENCES {
        return Err(SummaryValidationError::TooManyEffectReferences {
            actual: references,
            limit: MAX_SUMMARY_EFFECT_REFERENCES,
        });
    }
    Ok(canonical.into_boxed_slice())
}

fn canonicalize_dependencies(
    mut dependencies: Vec<SummaryDependencyKey>,
) -> Result<Box<[SummaryDependencyKey]>, SummaryValidationError> {
    dependencies.sort_unstable();
    dependencies.dedup();
    if dependencies.len() > MAX_SUMMARY_DEPENDENCIES {
        return Err(SummaryValidationError::TooManyDependencies {
            actual: dependencies.len(),
            limit: MAX_SUMMARY_DEPENDENCIES,
        });
    }
    Ok(dependencies.into_boxed_slice())
}

fn recursive_edges_for_dependencies(
    caller: &ProcedureSummaryIdentity,
    dependencies: &[SummaryDependencyKey],
) -> Vec<SummaryRecursiveEdge> {
    dependencies
        .iter()
        .filter_map(|dependency| match dependency {
            SummaryDependencyKey::Recursive(callee) => Some(SummaryRecursiveEdge::new(
                caller.clone(),
                (**callee).clone(),
            )),
            SummaryDependencyKey::Complete(_) => None,
        })
        .collect()
}

#[doc(hidden)]
pub fn complete_dependency_is_internal(
    key: &ProcedureSummaryKey,
    batch_identities: &[ProcedureSummaryIdentity],
) -> bool {
    batch_identities.binary_search(key.identity()).is_ok()
}

fn canonicalize_recursive_topology(
    mut topology: Vec<SummaryRecursiveEdge>,
    owner: &ProcedureSummaryIdentity,
    dependencies: &[SummaryDependencyKey],
) -> Result<Box<[SummaryRecursiveEdge]>, SummaryValidationError> {
    if topology.len() > MAX_SUMMARY_DEPENDENCIES {
        return Err(SummaryValidationError::TooManyDependencies {
            actual: topology.len(),
            limit: MAX_SUMMARY_DEPENDENCIES,
        });
    }
    topology.sort_unstable();
    topology.dedup();
    for edge in &topology {
        if edge.caller() != owner
            || !dependencies.iter().any(|dependency| {
                matches!(dependency, SummaryDependencyKey::Recursive(callee) if callee.as_ref() == edge.callee())
            })
        {
            return Err(SummaryValidationError::RecursiveTopologyDependencyMismatch);
        }
    }
    Ok(topology.into_boxed_slice())
}

fn validate_effect_dependencies(
    effects: &[SummaryEffect],
    dependencies: &[SummaryDependencyKey],
) -> Result<(), SummaryValidationError> {
    let mut referenced = Vec::new();
    for effect in effects {
        match &effect.key {
            SummaryEffectKey::Call { callee, .. } => referenced.push((**callee).clone()),
            SummaryEffectKey::AmbiguousCall { candidates, .. } => {
                referenced.extend_from_slice(candidates)
            }
            SummaryEffectKey::Allocation { .. }
            | SummaryEffectKey::Escape { .. }
            | SummaryEffectKey::UnknownCall { .. }
            | SummaryEffectKey::UnknownCallBoundary { .. }
            | SummaryEffectKey::Sanitize { .. }
            | SummaryEffectKey::Concurrency(_) => {}
        }
    }
    referenced.sort_unstable();
    referenced.dedup();
    if referenced.as_slice() != dependencies {
        return Err(SummaryValidationError::EffectDependenciesMismatch);
    }
    Ok(())
}

struct ProductiveContinuations<'summary> {
    rows: HashMap<SummaryPort, Vec<&'summary SummaryTransfer>>,
    invocation_outputs: HashSet<SummaryPort>,
    work: usize,
}

fn productive_continuations<'summary>(
    second: &'summary [SummaryTransfer],
    boundaries: &SummaryBoundaryMap,
) -> Result<ProductiveContinuations<'summary>, SummaryCompositionError> {
    let mut second_by_input: HashMap<SummaryPort, Vec<&SummaryTransfer>> =
        map_with_capacity(second.len());
    for row in second {
        second_by_input
            .entry(row.input.clone())
            .or_default()
            .push(row);
    }
    let mut continuations: HashMap<SummaryPort, Vec<&SummaryTransfer>> =
        map_with_capacity(boundaries.bindings().len());
    let mut invocation_outputs: HashSet<SummaryPort> =
        set_with_capacity(boundaries.bindings().len());
    let mut work = 0_usize;
    for binding in boundaries.bindings() {
        work = checked_composition_work(work, 1)?;
        invocation_outputs.insert(binding.output.clone());
        if let Some(rows) = second_by_input.get(&binding.input) {
            work = checked_composition_work(work, rows.len())?;
            continuations
                .entry(binding.output.clone())
                .or_default()
                .extend(rows.iter().copied());
        }
    }
    Ok(ProductiveContinuations {
        rows: continuations,
        invocation_outputs,
        work,
    })
}

fn checked_composition_work(
    current: usize,
    added: usize,
) -> Result<usize, SummaryCompositionError> {
    let work = current.saturating_add(added);
    if work > MAX_SUMMARY_COMPOSITION_STEPS {
        return Err(SummaryCompositionError::CompositionWorkExceeded {
            limit: MAX_SUMMARY_COMPOSITION_STEPS,
        });
    }
    Ok(work)
}

fn insert_composed_transfer(
    composed: &mut HashMap<(SummaryPort, SummaryExit), (SummaryEvidence, bool)>,
    transfer: SummaryTransfer,
) -> Result<(), SummaryCompositionError> {
    let key = (transfer.input, transfer.exit);
    if let Some(existing) = composed.get_mut(&key) {
        existing.0 = existing
            .0
            .join(&transfer.evidence)
            .map_err(SummaryCompositionError::InvalidResult)?;
        existing.1 &= transfer.preserves_member_contents;
        return Ok(());
    }
    if composed.len() == MAX_SUMMARY_TRANSFERS {
        return Err(SummaryCompositionError::TooManyComposedTransfers {
            limit: MAX_SUMMARY_TRANSFERS,
        });
    }
    composed.insert(key, (transfer.evidence, transfer.preserves_member_contents));
    Ok(())
}

fn summary_families_compatible(
    left: &ProcedureSummaryIdentity,
    right: &ProcedureSummaryIdentity,
) -> bool {
    left.schema() == right.schema()
        && left.semantics() == right.semantics()
        && left.context() == right.context()
        && left.behavior() == right.behavior()
}

fn effect_reference_count(effect: &SummaryEffectKey) -> usize {
    match effect {
        SummaryEffectKey::Call { .. } => 1,
        SummaryEffectKey::AmbiguousCall { candidates, .. } => candidates.len(),
        SummaryEffectKey::Allocation { .. }
        | SummaryEffectKey::Escape { .. }
        | SummaryEffectKey::UnknownCall { .. }
        | SummaryEffectKey::UnknownCallBoundary { .. }
        | SummaryEffectKey::Sanitize { .. }
        | SummaryEffectKey::Concurrency(_) => 0,
    }
}

fn dependency_heap_bytes(dependency: &SummaryDependencyKey) -> usize {
    match dependency {
        SummaryDependencyKey::Complete(key) => {
            size_of::<ProcedureSummaryKey>().saturating_add(procedure_key_heap_bytes(key))
        }
        SummaryDependencyKey::Recursive(identity) => {
            size_of::<ProcedureSummaryIdentity>().saturating_add(identity_heap_bytes(identity))
        }
    }
}

fn recursive_edge_heap_bytes(edge: &SummaryRecursiveEdge) -> usize {
    identity_heap_bytes(edge.caller()).saturating_add(identity_heap_bytes(edge.callee()))
}

fn evidence_heap_bytes(evidence: &SummaryEvidence) -> usize {
    size_of_val(evidence.alternatives()).saturating_add(
        evidence
            .alternatives()
            .iter()
            .map(|alternative| {
                size_of_val(alternative.unproven_reasons())
                    .saturating_add(
                        alternative
                            .unproven_reasons()
                            .iter()
                            .map(|reason| reason.len())
                            .fold(0_usize, usize::saturating_add),
                    )
                    .saturating_add(size_of_val(alternative.incomplete_reasons()))
                    .saturating_add(
                        alternative
                            .incomplete_reasons()
                            .iter()
                            .map(|reason| reason.len())
                            .fold(0_usize, usize::saturating_add),
                    )
            })
            .fold(0_usize, usize::saturating_add),
    )
}

fn effect_heap_bytes(effect: &SummaryEffect) -> usize {
    let key_bytes = match effect.key() {
        SummaryEffectKey::Call { callee, .. } => {
            size_of_val(callee.as_ref()).saturating_add(dependency_heap_bytes(callee))
        }
        SummaryEffectKey::AmbiguousCall { candidates, .. } => size_of_val(candidates.as_ref())
            .saturating_add(
                candidates
                    .iter()
                    .map(dependency_heap_bytes)
                    .fold(0_usize, usize::saturating_add),
            ),
        SummaryEffectKey::Sanitize { removed, .. } => size_of_val(removed.as_ref()).saturating_add(
            removed
                .iter()
                .map(|label| label.len())
                .fold(0_usize, usize::saturating_add),
        ),
        SummaryEffectKey::Concurrency(effect) => concurrency_effect_heap_bytes(effect),
        SummaryEffectKey::Allocation { .. }
        | SummaryEffectKey::Escape { .. }
        | SummaryEffectKey::UnknownCall { .. }
        | SummaryEffectKey::UnknownCallBoundary { .. } => 0,
    };
    key_bytes.saturating_add(evidence_heap_bytes(effect.evidence()))
}

fn concurrency_effect_heap_bytes(effect: &SummaryConcurrencyEffect) -> usize {
    fn path_bytes(path: &SummaryConcurrencyAccessPath) -> usize {
        size_of_val(path.selectors()).saturating_add(
            path.selectors()
                .iter()
                .map(|selector| match selector {
                    SummaryConcurrencyAccessSelector::Property(property) => property.len(),
                    SummaryConcurrencyAccessSelector::Field(_)
                    | SummaryConcurrencyAccessSelector::Aggregate
                    | SummaryConcurrencyAccessSelector::ConstantIndex(_)
                    | SummaryConcurrencyAccessSelector::Index(_)
                    | SummaryConcurrencyAccessSelector::AnyIndex => 0,
                })
                .fold(0_usize, usize::saturating_add),
        )
    }

    match effect.kind() {
        SummaryConcurrencyEffectKind::Unsupported { protocol } => protocol.len(),
        SummaryConcurrencyEffectKind::Access {
            location,
            must_hold,
            ..
        } => path_bytes(location)
            .saturating_add(size_of_val(must_hold.as_ref()))
            .saturating_add(
                must_hold
                    .iter()
                    .map(|requirement| path_bytes(requirement.lock()))
                    .fold(0_usize, usize::saturating_add),
            ),
        SummaryConcurrencyEffectKind::Allocation { location }
        | SummaryConcurrencyEffectKind::Atomic { location, .. } => path_bytes(location),
        SummaryConcurrencyEffectKind::Alias { source, target } => {
            path_bytes(source).saturating_add(path_bytes(target))
        }
        SummaryConcurrencyEffectKind::TaskSpawn { group, timer, .. } => group
            .as_ref()
            .map_or(0, |group| path_bytes(&group.location))
            .saturating_add(timer.as_ref().map_or(0, path_bytes)),
        SummaryConcurrencyEffectKind::TaskJoin { group } => path_bytes(&group.location),
        SummaryConcurrencyEffectKind::OnceDo { once, .. } => path_bytes(once),
        SummaryConcurrencyEffectKind::SubtestRun { group, .. }
        | SummaryConcurrencyEffectKind::SubtestCleanup { group, .. } => path_bytes(&group.location),
        SummaryConcurrencyEffectKind::SubtestParallel { receiver, .. } => path_bytes(receiver),
        SummaryConcurrencyEffectKind::WaitGroupAdd { group, .. }
        | SummaryConcurrencyEffectKind::WaitGroupDone { group, .. }
        | SummaryConcurrencyEffectKind::WaitGroupWait { group, .. } => path_bytes(group),
        SummaryConcurrencyEffectKind::ModeledCall { .. } => 0,
        SummaryConcurrencyEffectKind::Lock { lock, .. } => path_bytes(lock),
        SummaryConcurrencyEffectKind::Synchronize { subject, .. } => path_bytes(subject),
        SummaryConcurrencyEffectKind::ChannelClose { channel, .. }
        | SummaryConcurrencyEffectKind::ChannelCloseAsync { channel, .. } => path_bytes(channel),
        SummaryConcurrencyEffectKind::ChannelClosePropagate { source, target, .. } => {
            path_bytes(source).saturating_add(path_bytes(target))
        }
        SummaryConcurrencyEffectKind::Publish { value, destination } => {
            path_bytes(value).saturating_add(path_bytes(destination))
        }
        SummaryConcurrencyEffectKind::Unpublished { value }
        | SummaryConcurrencyEffectKind::Escape { value } => path_bytes(value),
        SummaryConcurrencyEffectKind::OwnershipTransfer { value, destination } => {
            path_bytes(value).saturating_add(path_bytes(destination))
        }
        SummaryConcurrencyEffectKind::CondBind { condition, lock } => {
            path_bytes(condition).saturating_add(path_bytes(lock))
        }
        SummaryConcurrencyEffectKind::CondWait { condition } => path_bytes(condition),
        SummaryConcurrencyEffectKind::CondNotify { condition, .. } => path_bytes(condition),
        SummaryConcurrencyEffectKind::SyncMap { map, key, .. } => {
            path_bytes(map).saturating_add(key.as_ref().map_or(0, path_bytes))
        }
        SummaryConcurrencyEffectKind::TimerStop { timer, .. }
        | SummaryConcurrencyEffectKind::TimerReset { timer, .. } => path_bytes(timer),
    }
}

fn completeness_heap_bytes(completeness: &SummaryCompleteness) -> usize {
    let SummaryCompleteness::Partial(reasons) = completeness else {
        return 0;
    };
    incomplete_reasons_heap_bytes(reasons)
}

fn incomplete_reasons_heap_bytes(reasons: &[SummaryIncompleteReason]) -> usize {
    size_of_val(reasons).saturating_add(
        reasons
            .iter()
            .map(|reason| match reason {
                SummaryIncompleteReason::BudgetExceeded(reason)
                | SummaryIncompleteReason::SemanticGap(reason) => reason.len(),
                SummaryIncompleteReason::Cancelled
                | SummaryIncompleteReason::DependencyIncomplete(_)
                | SummaryIncompleteReason::ExternalModelIncomplete(_) => 0,
            })
            .fold(0_usize, usize::saturating_add),
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SummaryPublicationError {
    InvalidSummary(SummaryValidationError),
    IncompleteSummary,
    RequiresAtomicScc,
    EmptyScc,
    TooManySccMembers {
        actual: usize,
        limit: usize,
    },
    TooManySccDependencies {
        actual: usize,
        limit: usize,
    },
    DuplicateSccMember,
    DuplicateSccIdentity,
    SccMembershipMismatch,
    SccNotStronglyConnected,
    InternalDependencyMustBeRecursive,
    MissingDependency,
    MissingRecursiveDependency,
    MissingDeclaredRecursiveEdge,
    ConflictingEntry,
    CapacityExceeded {
        entries: usize,
        entry_limit: usize,
        bytes: usize,
        byte_limit: usize,
    },
}

impl fmt::Display for SummaryPublicationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSummary(error) => write!(formatter, "invalid summary batch: {error}"),
            Self::IncompleteSummary => {
                formatter.write_str("only complete summaries may be published for reuse")
            }
            Self::RequiresAtomicScc => {
                formatter.write_str("a recursive summary must be published with its complete SCC")
            }
            Self::EmptyScc => formatter.write_str("an SCC publication batch must not be empty"),
            Self::TooManySccMembers { actual, limit } => write!(
                formatter,
                "SCC publication has {actual} members, limit is {limit}"
            ),
            Self::TooManySccDependencies { actual, limit } => write!(
                formatter,
                "SCC publication has {actual} aggregate dependencies, limit is {limit}"
            ),
            Self::DuplicateSccMember => {
                formatter.write_str("SCC publication contains a duplicate procedure key")
            }
            Self::DuplicateSccIdentity => {
                formatter.write_str("SCC publication contains duplicate procedure identities")
            }
            Self::SccMembershipMismatch => formatter.write_str(
                "SCC publication does not exactly match every member's declared recursive group",
            ),
            Self::SccNotStronglyConnected => {
                formatter.write_str("recursive publication dependencies are not strongly connected")
            }
            Self::InternalDependencyMustBeRecursive => formatter.write_str(
                "dependencies on members of the same publication batch must be recursive",
            ),
            Self::MissingDependency => formatter
                .write_str("summary publication requires every exact dependency to be published"),
            Self::MissingRecursiveDependency => formatter.write_str(
                "recursive summary publication references an identity outside its atomic batch",
            ),
            Self::MissingDeclaredRecursiveEdge => formatter.write_str(
                "declared recursive topology is not represented by the source member's dependencies",
            ),
            Self::ConflictingEntry => formatter
                .write_str("a different complete summary is already published under this key"),
            Self::CapacityExceeded {
                entries,
                entry_limit,
                bytes,
                byte_limit,
            } => write!(
                formatter,
                "summary repository capacity exceeded: {entries}/{entry_limit} entries and {bytes}/{byte_limit} bytes"
            ),
        }
    }
}

impl std::error::Error for SummaryPublicationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidSummary(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod external_summary_mapping_tests {
    use super::is_valid_actual_to_formal_mapping;

    #[test]
    fn actual_to_formal_maps_can_omit_defaulted_formals_and_repeat_a_rest_formal() {
        assert!(is_valid_actual_to_formal_mapping(&[0], 2));
        assert!(is_valid_actual_to_formal_mapping(&[0, 2], 3));
        assert!(is_valid_actual_to_formal_mapping(&[0, 1], 2));
        assert!(is_valid_actual_to_formal_mapping(&[], 2));
        // Several actuals share the rest formal 1, even past the formal count.
        assert!(is_valid_actual_to_formal_mapping(&[0, 1, 1], 6));
        assert!(is_valid_actual_to_formal_mapping(&[1; 7], 6));
        assert!(!is_valid_actual_to_formal_mapping(&[2], 2));
        assert!(!is_valid_actual_to_formal_mapping(&[0, 1, 2], 2));
    }
}

#[cfg(test)]
mod issue_22120_constructor_tests {
    use super::*;
    use crate::dataflow::call_model::UnmodeledCallBehavior;
    use brokk_bifrost_analysis::analyzer::semantic::{
        AdapterSemanticsVersion, ConfigurationFingerprint, ContentIdentity, DependencyFingerprint,
        SemanticIrVersion, SemanticLanguage, SourceAnchor, SourcePosition, SourceRevision,
        SourceSpan, unmaterialized_external_mount, unmaterialized_external_path,
    };
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon(
        "#22120: forged mapped bindings and synthetic locator fallback cannot bypass call authorization"
    )]
    fn forged_mapped_binding_rejects_unsupported_ports() {
        let anchor = SourceAnchor::new(
            SourceSpan::new(SourcePosition::new(0, 0, 0), SourcePosition::new(1, 0, 1)).unwrap(),
            0,
        );
        let declaration = |arity| {
            DeclarationLocator::new(vec![
                DeclarationSegment::named(
                    DeclarationSegmentKind::Method,
                    "selected",
                    anchor,
                    arity,
                )
                .unwrap(),
            ])
            .unwrap()
        };
        let language = SemanticLanguage::Standard(Language::CSharp);
        let formal = SemanticLocator::new(
            unmaterialized_external_mount(),
            unmaterialized_external_path(),
            language,
            declaration(3),
            SemanticRole::Procedure,
            anchor,
        );
        let model = ExternalSummaryModelId::new("test.selected").unwrap();
        let content = ExternalSummaryContentHash::hash_bytes(b"model");
        let origin = ExternalSummaryOrigin::new(model.clone(), content, 1, false).unwrap();
        let internal =
            ExternalSummaryTarget::internal_summary_locator(&formal, model.as_str()).unwrap();
        let artifact = SemanticArtifactKey::new(
            internal.mount(),
            internal.path().clone(),
            language,
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"source"),
            },
            AdapterSemanticsVersion::hash_bytes("test", b"adapter").unwrap(),
            SemanticIrVersion::hash_bytes(b"ir"),
            ConfigurationFingerprint::hash_bytes(b"config"),
            DependencyFingerprint::hash_bytes(b"deps"),
        );
        let identity = ProcedureSummaryIdentity::new(
            artifact,
            internal.declaration().clone(),
            SummarySchemaVersion::CURRENT,
            SummarySemanticsVersion::hash_bytes(b"semantics"),
            SummaryContextKey::hash_bytes(b"context"),
            SummaryBehaviorKey::hash_bytes(b"behavior"),
            SummaryOrigin::External(origin),
        );
        let compatibility = ExternalSummaryCompatibilityKey::new(
            identity.schema(),
            identity.semantics(),
            identity.context(),
            identity.behavior(),
            identity.artifact().dependencies(),
            UnmodeledCallBehavior::Paranoid,
        );
        let make = |output, effects| {
            let transfer = SummaryTransfer::try_new(
                SummaryPort::Parameter(0),
                SummaryExit::try_new(SummaryExitKind::Normal, output).unwrap(),
                SummaryEvidence::proven_complete(),
            )
            .unwrap();
            SemanticProcedureSummary::try_new(
                ProcedureSummaryKey::try_new(identity.clone(), &[], None).unwrap(),
                vec![transfer],
                effects,
                vec![],
                SummaryCompleteness::Complete,
            )
            .unwrap()
        };
        let actual = SemanticLocator::new(
            formal.mount(),
            formal.path().clone(),
            language,
            declaration(2),
            SemanticRole::Procedure,
            anchor,
        );
        let binding = UnmaterializedExternalSummaryCallShapeBinding {
            actual_locator: actual,
            actual_to_formal: Some(vec![0, 2].into_boxed_slice()),
            receiver_binds_first_formal: false,
            formal_locator: formal,
            model_id: model.as_str().into(),
            content: content.digest(),
            contract_version: 1,
            covers_overrides: false,
            possible_runtime_target: false,
        };
        let identity = ExternalSummaryCallIdentity::from_digest(StableDigest::sha256(b"test-call"));
        let authorization = |binding| CallAuthorizedUnmaterializedSummaryBinding {
            call: identity,
            slot: ExternalSummaryCallSlot::Declared,
            binding,
        };
        let direct = ExternalSemanticSummarySet::try_new(
            vec![make(SummaryPort::NormalReturn, vec![])],
            compatibility,
        )
        .unwrap();
        assert!(is_unmaterialized_external_artifact_locator(&internal));
        assert!(direct.summary_for(&internal).is_none());
        assert!(direct.summary_and_actual_to_formal_for(&internal).is_none());
        assert!(
            direct
                .summary_for_boundary(&DispatchBoundaryKind::External(Some(internal.clone())))
                .is_none()
        );
        assert!(direct.fingerprint_for(&internal).is_none());
        assert!(
            direct
                .summary_for_call_identity_target(
                    identity,
                    ExternalSummaryCallSlot::Declared,
                    &internal
                )
                .is_none()
        );
        let authorized =
            ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
                vec![],
                vec![make(SummaryPort::NormalReturn, vec![])],
                vec![authorization(binding.clone())],
                compatibility,
            )
            .unwrap();
        assert!(
            authorized
                .summary_for_call_identity_target(
                    identity,
                    ExternalSummaryCallSlot::Declared,
                    &binding.actual_locator
                )
                .is_some()
        );
        assert!(
            authorized
                .summary_for_call_identity_target(
                    ExternalSummaryCallIdentity::from_digest(StableDigest::sha256(b"unapproved")),
                    ExternalSummaryCallSlot::Declared,
                    &binding.actual_locator
                )
                .is_none()
        );
        for output in [
            SummaryPort::Capture(SummaryLocationKey::hash_bytes(b"capture")),
            SummaryPort::Heap(SummaryLocationKey::hash_bytes(b"heap")),
        ] {
            assert!(matches!(
                ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
                    vec![],
                    vec![make(output, vec![])],
                    vec![authorization(binding.clone())],
                    compatibility
                ),
                Err(ExternalSummarySetError::InvalidTargetAlias)
            ));
        }
        let concurrency = SummaryEffect::new(
            SummaryEffectKey::Concurrency(SummaryConcurrencyEffect::modeled(
                SummaryEventKey::hash_bytes(b"concurrency"),
                SummaryConcurrencyEffectKind::Unsupported {
                    protocol: "test".into(),
                },
            )),
            SummaryEvidence::proven_complete(),
        );
        assert!(matches!(
            ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
                vec![],
                vec![make(SummaryPort::NormalReturn, vec![concurrency])],
                vec![authorization(binding.clone())],
                compatibility
            ),
            Err(ExternalSummarySetError::InvalidTargetAlias)
        ));
        assert!(
            ExternalSemanticSummarySet::try_new_with_call_authorized_unmaterialized_bindings(
                vec![],
                vec![make(SummaryPort::NormalReturn, vec![])],
                vec![authorization(binding)],
                compatibility
            )
            .is_ok()
        );
    }
}
