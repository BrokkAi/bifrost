use super::dispatch::{DispatchBoundaryClass, DispatchProof};
use super::{
    DerivationExecutionCause, EXECUTION_DEPENDENT, GapCapture, GapSite, Incompleteness,
    WorkspaceRelativePath,
};
use brokk_bifrost_analysis::analyzer::i_analyzer::RustDispatchTopologyCoverage;
use brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput;
use brokk_bifrost_analysis::analyzer::workspace_authority::{CaptureScopedMemo, memo_attribution};
use brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict;
use std::mem::{align_of, size_of};
use std::sync::Arc;

use super::taint::{SemanticTaintFindingValue, TaintQueryState};
use super::typestate::{SemanticTypestateFindingValue, TypestateQueryState};
use super::value_flow::{SemanticFlowEndpointValue, SemanticFlowWitnessValue, ValueFlowQueryState};
use super::witness_projection::{bounded_reason, saturating_u64};
use super::{
    CodeQueryCallResult, CodeQueryControlEdge, CodeQueryDiagnostic, CodeQueryDiagnosticCode,
    CodeQueryDiagnosticImpact, CodeQueryExhaustedCharge, CodeQueryExhaustedRoot,
    CodeQueryProcedure, CodeQueryProgramPoint, CodeQueryProgramPointBoundary,
    CodeQueryProgramPointRef, CodeQueryRange, CodeQuerySemanticCompleteness,
    CodeQuerySemanticEvidence, CodeQuerySemanticLimits, CodeQuerySemanticProof,
    CodeQuerySemanticReceipt, CodeQuerySemanticWork, DeclarationValue, SeedMatch, seed_range,
};
use crate::analyzer::semantic::SemanticArtifactActiveMemory;
use crate::analyzer::semantic::workspace_oracle::dispatch::{
    ProcedureLookupProgress, ProcedureSourceRangeIndex,
};
use crate::analyzer::semantic::workspace_oracle::{
    PreparedSourceDispatchSession, ProcedureRangeLookupStatus, RuntimeKeyedReadFilter,
    RuntimeKeyedReadResult, procedures_for_definition_with_limits, procedures_for_source_ranges,
};
use crate::analyzer::semantic::{
    CallBinding, CallSiteHandle, CallableTarget, CallableTargetResolution, CapabilitySupport,
    ContentIdentity, ControlEdge, ControlEdgeHandle, ControlEdgeId, DeclarationSegmentKind,
    DispatchBoundaryKind, DispatchHints, DispatchOracle, DurableCallContext, DurableObjectIdentity,
    Evidence, EvidenceCompleteness, ExecutionTiming, FILE_INITIALIZER_SEGMENT_NAME, HeapOracle,
    LengthDelimitedDigest, ObservationPhase, OracleCallContext, OracleLimits, ProcedureHandle,
    ProcedureId, ProcedureKind, ProcedurePortKind, ProcedureSemantics, ProgramPointHandle,
    ProgramPointId, ProofStatus, SemanticArtifact, SemanticArtifactLeaseChild,
    SemanticArtifactLeaseError, SemanticArtifactLeaseLiveReservation, SemanticArtifactLeaseSet,
    SemanticArtifactLeaseSnapshot, SemanticArtifactLeaseWindow, SemanticBudget,
    SemanticBudgetExceeded, SemanticBudgetScopeSnapshot, SemanticCapability, SemanticEffect,
    SemanticExecutionBudget, SemanticExecutionBudgetSnapshot, SemanticLocator, SemanticOutcome,
    SemanticRequest, SemanticRole, SemanticWork, SourceMapping, SourceMappingKind, SourceSpan,
    StructuralNodeIdentity, ValueAtPoint, ValueFlowEndpoint, ValueFlowOracle,
    ValueFlowRelationKind, ValueHandle, ValueId, WorkspaceMountId,
};
use crate::analyzer::semantic_model::{
    CompiledConcurrencyEffect, Completeness, ProcedureSummaryApplicability,
    ProcedureSummaryMemberKey, SemanticModelMatchDisposition, SemanticModelOverlay,
};
use crate::analyzer::store::cache_budget::RetainedHeap;
use crate::analyzer::{ProjectFile, WorkspaceAnalyzer};
use crate::cancellation::CancellationToken;
use crate::hash::{HashMap, HashSet};
use crate::structural::analysis_context::{
    ProtocolRef, QueryAnalysisContext, TaintResultRef, ValueFlowPlanRef,
};
use crate::text_utils::compute_line_starts;
use brokk_bifrost_analysis::analyzer::semantic::workspace_oracle::SelectedPatternObservation;
use brokk_bifrost_core::analyzer::model::Language;
use brokk_bifrost_core::execution_memory_budget::{
    ExecutionMemoryBudget, MemoryBudgetExceeded, MemoryReservation,
};
use brokk_bifrost_rql::WitnessTraversal;

fn aggregate_coverage_reasons(reasons: Vec<String>) -> Vec<String> {
    let mut indices = HashMap::<String, usize>::default();
    let mut ordered: Vec<(String, usize)> = Vec::new();
    for reason in reasons {
        if let Some(&index) = indices.get(&reason) {
            ordered[index].1 += 1;
        } else {
            indices.insert(reason.clone(), ordered.len());
            ordered.push((reason, 1));
        }
    }
    ordered
        .into_iter()
        .map(|(reason, count)| {
            if count == 1 {
                reason
            } else {
                format!("{reason} x{count}")
            }
        })
        .collect()
}

#[cfg(test)]
thread_local! {
    pub(super) static DIAGNOSTIC_SOURCE_RENDERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static RELATED_FLOW_REASON_RENDERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Debug, Clone)]
struct SemanticSourceSnapshot {
    source: Arc<str>,
    line_starts: Arc<[usize]>,
}

impl SemanticSourceSnapshot {
    fn new(source: String) -> Self {
        let line_starts = compute_line_starts(&source).into();
        Self {
            source: Arc::from(source),
            line_starts,
        }
    }

    fn retained_bytes(&self) -> usize {
        const ARC_HEADER_BYTES: usize = 2 * size_of::<usize>();
        const ALLOCATION_HEADER_BYTES: usize = 2 * size_of::<usize>();
        const ARC_ALLOCATION_PADDING_BYTES: usize = align_of::<usize>() - 1;
        size_of::<Self>()
            .saturating_add(2 * ARC_HEADER_BYTES)
            .saturating_add(2 * ALLOCATION_HEADER_BYTES)
            .saturating_add(2 * ARC_ALLOCATION_PADDING_BYTES)
            .saturating_add(self.source.len())
            .saturating_add(self.line_starts.len().saturating_mul(size_of::<usize>()))
    }
}

#[derive(Debug, Clone, Default)]
struct SemanticQueryQuality {
    proof_reason: Option<Arc<str>>,
    completeness_reason: Option<Arc<str>>,
}

impl SemanticQueryQuality {
    fn unproven_partial(reason: impl Into<Arc<str>>) -> Self {
        let reason = reason.into();
        Self {
            proof_reason: Some(Arc::clone(&reason)),
            completeness_reason: Some(reason),
        }
    }

    fn partial(reason: impl Into<Arc<str>>) -> Self {
        Self {
            proof_reason: None,
            completeness_reason: Some(reason.into()),
        }
    }

    fn combine(&self, other: &Self) -> Self {
        Self {
            proof_reason: self
                .proof_reason
                .clone()
                .or_else(|| other.proof_reason.clone()),
            completeness_reason: self
                .completeness_reason
                .clone()
                .or_else(|| other.completeness_reason.clone()),
        }
    }

    fn is_complete(&self) -> bool {
        self.proof_reason.is_none() && self.completeness_reason.is_none()
    }

    fn exact_selection_incomplete_reason(&self) -> Option<String> {
        if self.is_complete() {
            return None;
        }
        let mut reasons = Vec::new();
        if let Some(reason) = &self.proof_reason {
            reasons.push(format!("proof: {reason}"));
        }
        if let Some(reason) = &self.completeness_reason {
            reasons.push(format!("coverage: {reason}"));
        }
        Some(reasons.join("; "))
    }
}

/// A query result address; it never retains the addressed executable artifact.
#[derive(Debug, Clone)]
pub(super) struct SemanticProcedureReferenceValue {
    pub(super) file: ProjectFile,
    pub(super) key: crate::analyzer::semantic::SemanticArtifactKey,
    pub(super) locator: SemanticLocator,
    pub(super) source_range_holes: Box<[SourceSpan]>,
    pub(super) public: CodeQueryProcedure,
    pub(super) byte_span: std::ops::Range<usize>,
}

impl SemanticProcedureReferenceValue {
    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        super::CodeQueryResultRef::Procedure {
            id: self.public.id.clone(),
            path: self.public.path.clone(),
            procedure_kind: self.public.procedure_kind,
            range: self.public.range,
            source_owner: None,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct SemanticProgramPointReferenceValue {
    pub(super) procedure: SemanticProcedureReferenceValue,
    pub(super) id: ProgramPointId,
    pub(super) public: CodeQueryProgramPoint,
    pub(super) byte_span: std::ops::Range<usize>,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticControlEdgeReferenceValue {
    pub(super) procedure: SemanticProcedureReferenceValue,
    pub(super) id: ControlEdgeId,
    pub(super) public: CodeQueryControlEdge,
    pub(super) byte_span: std::ops::Range<usize>,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticProcedureValue {
    pub(super) handle: ProcedureHandle,
    file: ProjectFile,
    source: SemanticSourceSnapshot,
    quality: SemanticQueryQuality,
}

#[cfg(test)]
impl SemanticProcedureValue {
    pub(super) fn fixture(handle: ProcedureHandle, file: ProjectFile, source: &str) -> Self {
        Self {
            handle,
            file,
            source: SemanticSourceSnapshot::new(source.to_owned()),
            quality: SemanticQueryQuality {
                proof_reason: None,
                completeness_reason: None,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct SemanticProgramPointValue {
    pub(super) handle: ProgramPointHandle,
    file: ProjectFile,
    source: SemanticSourceSnapshot,
    quality: SemanticQueryQuality,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticControlEdgeValue {
    pub(super) handle: ControlEdgeHandle,
    file: ProjectFile,
    source: SemanticSourceSnapshot,
    quality: SemanticQueryQuality,
}

#[derive(Debug, Clone)]
pub(super) struct SemanticCallResultValue {
    pub(super) handle: CallSiteHandle,
    pub(super) ordinal: usize,
    pub(super) value: ValueId,
    pub(super) site_id: String,
    pub(super) site_ast_id: String,
    source_mapping_exact: bool,
    file: ProjectFile,
    source: SemanticSourceSnapshot,
    quality: SemanticQueryQuality,
}

#[derive(Debug, Clone)]
pub(super) struct ExactObjectIdentity {
    pub(super) id: String,
    pub(super) cardinality: &'static str,
}

#[derive(Debug, Clone)]
struct SemanticSourceCallCandidate {
    span: std::ops::Range<usize>,
    procedure: ProcedureHandle,
    call: CallSiteHandle,
}

type SemanticSourceCallIndexKey = (ProjectFile, ProcedureId);

#[derive(Debug, Default)]
struct SemanticSourceCallIndex {
    candidates: Box<[SemanticSourceCallCandidate]>,
}

impl SemanticSourceCallIndex {
    const ALLOCATION_HEADER_BYTES: usize = 2 * size_of::<usize>();
    const HASH_BUCKET_SLACK_BYTES: usize = 4 * size_of::<usize>();
    const ALLOCATION_PADDING_BYTES: usize = align_of::<SemanticSourceCallCandidate>() - 1;
    // Hashbrown's bucket/control layout is private. The outer cache retains at
    // most one entry for each charged index, so four bucket-widths per entry is
    // the same conservative sparse-table allowance used by semantic leases.
    const OUTER_BUCKET_SLOP: usize = 4;

    fn outer_entry_retained_bytes() -> usize {
        let bucket = size_of::<SemanticSourceCallIndexKey>()
            + size_of::<Option<Self>>()
            + size_of::<usize>()
            + Self::HASH_BUCKET_SLACK_BYTES;
        Self::ALLOCATION_HEADER_BYTES + bucket * Self::OUTER_BUCKET_SLOP
    }

    fn candidate_storage_retained_bytes(
        call_sites: usize,
    ) -> Result<usize, SemanticArtifactLeaseError> {
        if call_sites == 0 {
            return Ok(0);
        }
        call_sites
            .checked_mul(size_of::<SemanticSourceCallCandidate>())
            .and_then(|bytes| bytes.checked_add(Self::ALLOCATION_HEADER_BYTES))
            .and_then(|bytes| bytes.checked_add(Self::ALLOCATION_PADDING_BYTES))
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
    }

    /// Exact structural-call storage plus conservative outer-map metadata,
    /// reserved before either allocation is made.
    fn reservation_bytes(call_sites: usize) -> Result<usize, SemanticArtifactLeaseError> {
        Self::outer_entry_retained_bytes()
            .checked_add(Self::candidate_storage_retained_bytes(call_sites)?)
            .ok_or(SemanticArtifactLeaseError::RetainedBytesOverflow)
    }

    /// Physical metadata retained after this index enters the query cache.
    /// Artifact allocations reached through the handles are accounted by the
    /// exact lease set and are intentionally not charged again here.
    fn retained_bytes(&self) -> Result<usize, SemanticArtifactLeaseError> {
        Self::reservation_bytes(self.candidates.len())
    }

    fn exact_candidates(&self, range: crate::analyzer::Range) -> &[SemanticSourceCallCandidate] {
        let key = (range.start_byte, range.end_byte);
        let start = self
            .candidates
            .partition_point(|candidate| (candidate.span.start, candidate.span.end) < key);
        let end = self
            .candidates
            .partition_point(|candidate| (candidate.span.start, candidate.span.end) <= key);
        &self.candidates[start..end]
    }
}

fn unique_exact_source_call_candidate(
    indexes: &[Arc<SemanticSourceCallIndex>],
    range: crate::analyzer::Range,
) -> Option<SemanticSourceCallCandidate> {
    let mut exact = indexes
        .iter()
        .flat_map(|index| index.exact_candidates(range));
    let candidate = exact.next()?;
    exact.next().is_none().then(|| candidate.clone())
}

/// Why an active retained-byte probe missed.
enum ActiveRetainedMiss {
    RetainedLimit { retained: usize },
    ExecutionMemory(MemoryBudgetExceeded),
}

#[derive(Debug, Clone)]
enum CachedSemanticMaterialization {
    Outcome {
        outcome: SemanticOutcome<Arc<SemanticArtifact>>,
        source: Option<SemanticSourceSnapshot>,
        /// Why `source` is `None` although the outcome has an artifact. A
        /// source-requiring hit refuses with it; an artifact-only hit ignores
        /// it and derives from the native outcome.
        source_refusal: Option<SemanticSourceRefusal>,
    },
    OperationalRefusal(ArtifactUnavailable, Arc<str>),
    FileBudgetExhausted,
    RetainedBudgetExhausted,
}

struct CachedSemanticRecord {
    value: CachedSemanticMaterialization,
    /// Replayed into each consuming capture; never a telemetry event.
    resident_refused: bool,
}

impl CachedSemanticMaterialization {
    /// The producer failure a non-outcome entry records.
    fn refusal(&self) -> Option<ArtifactUnavailable> {
        match self {
            Self::Outcome { .. } => None,
            Self::OperationalRefusal(refusal, _) => Some(*refusal),
            Self::FileBudgetExhausted | Self::RetainedBudgetExhausted => {
                Some(ArtifactUnavailable::BUDGET)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum SemanticSourceRefusal {
    Unavailable,
    ParseVariantUnavailable,
    ArtifactRevisionMismatch,
}

/// Most files whose parsed exact syntax one query retains for call-site
/// dispatch. The pipeline visits call sites grouped by file, so a small
/// least-recently-used set reuses each file's parse across its call sites.
/// An unbounded set would hold a parsed tree for every file that a
/// whole-workspace selector touches, for the whole query.
const PREPARED_SOURCE_DISPATCH_FILE_CAP: usize = 16;

struct PreparedSourceDispatchCache<'a> {
    file: ProjectFile,
    session: PreparedSourceDispatchSession<'a>,
    retained_bytes: usize,
}

struct ProcedureRangeLookupDiagnostics {
    file_local_completeness: bool,
    budget_reason: &'static str,
    cancellation_message: &'static str,
}

/// Why a file's semantic artifact could not be had, as the typed diagnostic
/// code and incompleteness class of the actual producer failure. The producer
/// has already attached the matching diagnostic to the query when a caller
/// receives this, so a consumer that emits no rows still reports the cause. A
/// consumer must not rebuild a cause from the sticky `budget_exhausted` flag or
/// from an absent cache entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ArtifactUnavailable {
    code: CodeQueryDiagnosticCode,
    cause: Incompleteness,
}

impl ArtifactUnavailable {
    fn from_provider_error(error: &crate::analyzer::semantic::SemanticProviderError) -> Self {
        if error.execution_cause() == Some(DerivationExecutionCause::Budget) {
            Self::BUDGET
        } else {
            Self::PROVIDER
        }
    }

    const BUDGET: Self = Self {
        code: CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        cause: Incompleteness::Operational(DerivationExecutionCause::Budget),
    };
    const PROVIDER: Self = Self {
        code: CodeQueryDiagnosticCode::SemanticProviderFailed,
        cause: Incompleteness::Operational(DerivationExecutionCause::Provider),
    };
    const SNAPSHOT: Self = Self {
        code: CodeQueryDiagnosticCode::SemanticResultsOmitted,
        cause: Incompleteness::Operational(DerivationExecutionCause::Snapshot),
    };
    const CANCELLED: Self = Self {
        code: CodeQueryDiagnosticCode::Cancelled,
        cause: Incompleteness::Operational(DerivationExecutionCause::Cancelled),
    };

    /// The diagnostic code the producer attached.
    pub(super) fn code(self) -> CodeQueryDiagnosticCode {
        self.code
    }

    /// The incompleteness class the producer attached.
    pub(super) fn cause(self) -> Incompleteness {
        self.cause
    }

    /// Whether the refusal is a semantic budget stop, as opposed to a
    /// cancellation, provider, snapshot, capability or content refusal.
    pub(super) fn is_budget_exhausted(self) -> bool {
        self.cause == Incompleteness::Operational(DerivationExecutionCause::Budget)
    }

    /// The code and cause the native outcome reports. The shape mirrors
    /// [`SemanticQueryContext::report_incomplete_outcome`], which publishes
    /// the same pair.
    fn of_outcome<T>(outcome: &SemanticOutcome<T>) -> Self {
        match outcome {
            SemanticOutcome::Cancelled { .. } => Self::CANCELLED,
            SemanticOutcome::ExceededBudget { .. } => Self::BUDGET,
            SemanticOutcome::Unsupported { .. } => Self {
                code: CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
                cause: Incompleteness::Content,
            },
            SemanticOutcome::Complete { .. }
            | SemanticOutcome::Ambiguous { .. }
            | SemanticOutcome::Unknown { .. }
            | SemanticOutcome::Unproven { .. } => Self {
                code: CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                cause: Incompleteness::Content,
            },
        }
    }
}

#[derive(Clone, Copy)]
enum SemanticDiagnosticScope {
    File { withholds_file_only: bool },
    Adapter,
}

/// One guarded-paths execution owns both resident-account charges until handoff.
/// The semantic context remains accessible while summaries acquire file windows.
pub(super) struct GuardedPathsResidentAccount<'s, 'q> {
    pub(super) semantic: std::cell::RefCell<&'s mut SemanticQueryContext<'q>>,
    bytes: std::cell::Cell<usize>,
    /// A holder of optional residency outside the walk's own caches (the
    /// never-return memo), asked to give it all back when a required admission
    /// is refused.
    optional_yield: std::cell::RefCell<Option<OptionalYield>>,
}

struct ContractCaseIdentitySlot {
    file: ProjectFile,
    identities: std::rc::Rc<super::guarded_paths::identities::FileIdentities>,
    bytes: usize,
}

/// Gives back optional guarded-paths residency held outside a walk.
pub(super) type OptionalYield =
    std::rc::Rc<dyn Fn(&GuardedPathsResidentAccount<'_, '_>, &mut SemanticQueryContext<'_>)>;

#[cfg(test)]
thread_local! {
    /// Test ceiling on the contract-case identity tables charged together.
    pub(super) static CONTRACT_CASE_IDENTITY_POOL_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static GUARDED_PATHS_POOL_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
    pub(super) static GUARDED_PATHS_OBSERVED_RESIDENT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(super) static GUARDED_PATHS_POOL_PEAK: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl<'s, 'q> GuardedPathsResidentAccount<'s, 'q> {
    pub(super) fn new(semantic: &'s mut SemanticQueryContext<'q>) -> Self {
        Self {
            semantic: std::cell::RefCell::new(semantic),
            bytes: std::cell::Cell::new(0),
            optional_yield: std::cell::RefCell::new(None),
        }
    }

    /// Register, or with `None` remove, the holder of optional residency that a
    /// refused required admission asks to give everything back.
    pub(super) fn set_optional_yield(&self, hook: Option<OptionalYield>) {
        *self.optional_yield.borrow_mut() = hook;
    }

    /// Ask the registered holder to give back its optional residency.
    pub(super) fn yield_optional(&self, semantic: &mut SemanticQueryContext<'_>) {
        let hook = self.optional_yield.borrow().clone();
        if let Some(hook) = hook {
            hook(self, semantic);
        }
    }

    /// Admit a required allocation. A refusal reports its cause through the
    /// context's memory-budget diagnostic and makes the query execution
    /// dependent.
    pub(super) fn admit_using(
        &self,
        semantic: &mut SemanticQueryContext<'_>,
        bytes: usize,
    ) -> bool {
        if self.pool_fits(bytes) && semantic.admit_control_relation_bytes(bytes).is_ok() {
            self.record_admitted(semantic, bytes);
            return true;
        }
        semantic.mark_execution_dependent();
        false
    }

    /// Admit an optional cache allocation. A refusal is silent: it leaves no
    /// diagnostic, no exhausted-budget flag and no reuse verdict change,
    /// because the caller has a non-refusing fallback.
    pub(super) fn try_admit_using(
        &self,
        semantic: &mut SemanticQueryContext<'_>,
        bytes: usize,
    ) -> bool {
        if self.pool_fits(bytes) && semantic.try_admit_optional_resident_bytes(bytes) {
            self.record_admitted(semantic, bytes);
            return true;
        }
        false
    }

    #[cfg(test)]
    pub(super) fn retained_for_test(&self) -> usize {
        self.bytes.get()
    }

    fn pool_fits(&self, bytes: usize) -> bool {
        #[cfg(test)]
        let fits = GUARDED_PATHS_POOL_BYTES
            .with(|limit| bytes <= limit.get().saturating_sub(self.bytes.get()));
        #[cfg(not(test))]
        let fits = {
            let _ = (self, bytes);
            true
        };
        fits
    }

    fn record_admitted(&self, semantic: &mut SemanticQueryContext<'_>, bytes: usize) {
        #[cfg(test)]
        GUARDED_PATHS_POOL_PEAK
            .with(|peak| peak.set(peak.get().max(self.bytes.get().saturating_add(bytes))));
        semantic.guarded_paths_retained_bytes += bytes;
        #[cfg(test)]
        GUARDED_PATHS_OBSERVED_RESIDENT.with(|peak| {
            peak.set(peak.get().max(semantic.resident_for_test().1));
        });
        self.bytes.set(
            self.bytes
                .get()
                .checked_add(bytes)
                .expect("resident charge overflow"),
        );
    }

    pub(super) fn admit(&self, bytes: usize) -> bool {
        self.admit_using(&mut self.semantic.borrow_mut(), bytes)
    }

    pub(super) fn release_using(&self, semantic: &mut SemanticQueryContext<'_>, bytes: usize) {
        self.bytes.set(
            self.bytes
                .get()
                .checked_sub(bytes)
                .expect("refund exceeds guarded-paths residency"),
        );
        semantic.guarded_paths_retained_bytes -= bytes;
        semantic.active_retained_bytes = semantic
            .active_retained_bytes
            .checked_sub(bytes)
            .expect("guarded-paths active charge exists");
        semantic.active_reservation.release(bytes);
        if let Some(window) = &semantic.artifact_window {
            window.release_other_live_bytes(bytes);
        }
    }

    pub(super) fn release(&self, bytes: usize) {
        self.release_using(&mut self.semantic.borrow_mut(), bytes);
    }
}

impl Drop for GuardedPathsResidentAccount<'_, '_> {
    fn drop(&mut self) {
        self.release(self.bytes.get());
    }
}

pub(super) struct CallBindingAdmissionProof {
    armed: Arc<std::sync::atomic::AtomicBool>,
    before: (usize, usize, usize, usize),
}

impl CallBindingAdmissionProof {
    pub(super) fn finish(self) -> (usize, usize, usize, usize) {
        self.before
    }
}

impl Drop for CallBindingAdmissionProof {
    fn drop(&mut self) {
        self.armed
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(super) struct SemanticQueryContext<'a> {
    pub(super) reporting: SemanticReportingState,
    pub(super) barrier_out_at_sinks: bool,
    workspace: &'a WorkspaceAnalyzer,
    #[cfg(test)]
    pub(super) analyzer_override: Option<&'a dyn crate::analyzer::IAnalyzer>,
    cancellation: Option<&'a CancellationToken>,
    uncancelled: CancellationToken,
    limits: CodeQuerySemanticLimits,
    typestate_limits: super::CodeQueryTypestateLimits,
    value_flow_limits: super::CodeQueryValueFlowLimits,
    taint_limits: super::CodeQueryTaintLimits,
    workspace_generation: u64,
    analysis_context: Option<&'a QueryAnalysisContext>,
    /// The activation snapshot shared by every semantic row family in this
    /// query.
    semantic_model_input: SemanticModelInput,
    /// Why the snapshot has no Python standard-library surface, rendered the
    /// first time a Python procedure needs it and reused for this query.
    python_stdlib_unavailable_reason: Option<String>,
    budget: SemanticBudget,
    cache: HashMap<ProjectFile, CachedSemanticRecord>,
    diagnostics: Vec<CodeQueryDiagnostic>,
    // An isolated reporting scope can be restored after diagnostics are taken.
    // Its saved indices are valid only for the generation that produced them.
    diagnostics_generation: u64,
    exhausted_reasons: HashMap<usize, String>,
    /// Counts incomplete evidence before diagnostic deduplication, so an
    /// individual lock query can account for a repeated refusal as well.
    pub(super) lock_incomplete_events: u64,
    pub(super) lock_diagnostic_capture: Option<Vec<super::locks::LockDiagnostic>>,
    pub(super) lock_memo: super::locks::LockMemo,
    pub(super) recursion_memo: super::self_recursion::RecursionMemo,
    attempts: usize,
    receipt_execution: Option<(SemanticExecutionBudgetSnapshot, SemanticExecutionBudget)>,
    artifact_leases: SemanticArtifactLeaseChild,
    artifact_window: Option<SemanticArtifactLeaseWindow>,
    artifact_window_file: Option<ProjectFile>,
    initial_artifact_lease_error: Option<crate::analyzer::semantic::SemanticArtifactLeaseError>,
    promote_artifact_windows: bool,
    // Admission census only. The lease storage pins every visited owner across
    // file windows and receipts. A failed transaction drops this census before
    // the rejected owner can die, so no unpinned address can be reused.
    selected_pattern_heap: Option<RetainedHeap>,
    materialized_files: HashSet<ProjectFile>,
    /// Distinct files admitted against `max_materialized_files`. A file whose
    /// artifact was released and is re-acquired keeps its first admission.
    admitted_files: HashSet<ProjectFile>,
    /// The artifact key first materialized for each file in this request. It
    /// survives window release so a re-acquisition proves the same snapshot.
    pinned_artifact_keys: HashMap<ProjectFile, crate::analyzer::semantic::SemanticArtifactKey>,
    /// Outer plan frames whose retained rows borrow semantic artifact handles.
    pinned_downstream_row_holders: usize,
    cache_hits: usize,
    active_retained_bytes: usize,
    active_reservation: MemoryReservation,
    memory_budget: Arc<ExecutionMemoryBudget>,
    active_transient_bytes: Arc<std::sync::atomic::AtomicUsize>,
    active_artifacts: HashMap<usize, SemanticArtifactActiveMemory>,
    guarded_paths_retained_bytes: usize,
    /// File-wide Rust proofs shared by the contract-case seeds of one file.
    /// Only the current file is retained: moving to another file releases the
    /// table and its charge, so a query over many files never accumulates them.
    contract_case_identities: Option<ContractCaseIdentitySlot>,
    peak_retained_bytes: usize,
    resident_refusal_scope:
        Arc<brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope>,
    resident_refused: bool,
    file_admission_needs: HashMap<ProjectFile, (u64, usize, bool)>,
    call_binding_proof_armed: Arc<std::sync::atomic::AtomicBool>,
    retained_capacity_refusals: usize,
    other_retained_refusals: usize,
    traversal_steps: usize,
    indexed_source_identities: CaptureScopedMemo<HashMap<ProjectFile, Option<ContentIdentity>>>,
    source_call_indexes: CaptureScopedMemo<
        HashMap<SemanticSourceCallIndexKey, Option<Arc<SemanticSourceCallIndex>>>,
    >,
    rust_dispatch_topology_coverage:
        CaptureScopedMemo<HashMap<ProjectFile, RustDispatchTopologyCoverage>>,
    prepared_source_dispatch: CaptureScopedMemo<Vec<PreparedSourceDispatchCache<'a>>>,
    cpp_batch_loss: crate::analyzer::usages::call_relations::CppDispatchBatchLoss,
    budget_exhausted: bool,
    semantic_limit_reached: bool,
    pub(super) effect_work: super::CodeQueryEffectWork,
    typestate: TypestateQueryState,
    value_flow: ValueFlowQueryState,
    pub(super) lock_cfg_budget: crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmBudget,
    taint: TaintQueryState,
    type_flow: super::type_flow::TypeFlowQueryState,
    guard_bindings: Option<Arc<dyn super::MatchGuardBindingSource>>,
    /// The execution dependences this context marked; the query result joins
    /// it into its reuse verdict.
    reuse: ReuseVerdict,
    reuse_causes: u8,
}

type SemanticDiagnosticKey = (CodeQueryDiagnosticCode, ProjectFile, String, Option<String>);

#[derive(Default)]
pub(super) struct SemanticReportingState {
    reported: HashMap<SemanticDiagnosticKey, (u64, usize)>,
}

pub(super) struct ModeledTaskSpawn {
    pub(super) call: CallSiteHandle,
    pub(super) callable: ValueId,
}

/// One typed semantic call edge retained for procedure-scoped `callees`.
/// Callback edges keep the exact registering call and the oracle's independent
/// proof and completeness axes; their target is the closure procedure whose
/// identity was substituted through the callee's invoked formal.
#[derive(Debug, Clone)]
pub(super) struct SemanticProcedureCallEdge {
    pub(super) call: CallSiteHandle,
    pub(super) target: SemanticProcedureValue,
    pub(super) proof: ProofStatus,
    pub(super) completeness: EvidenceCompleteness,
    pub(super) callback_invocation: bool,
}

fn quality_for_oracle_evidence(
    proof: &ProofStatus,
    completeness: &EvidenceCompleteness,
) -> SemanticQueryQuality {
    SemanticQueryQuality {
        proof_reason: match proof {
            ProofStatus::Proven => None,
            ProofStatus::Unproven(reason) => Some(Arc::from(reason.as_ref())),
        },
        completeness_reason: match completeness {
            EvidenceCompleteness::Complete => None,
            EvidenceCompleteness::Partial(reason) => Some(Arc::from(reason.as_ref())),
        },
    }
}

fn quality_from_oracle_outcome<T>(
    outcome: &SemanticOutcome<T>,
    operation: &str,
) -> SemanticQueryQuality {
    if outcome.is_complete() {
        SemanticQueryQuality::default()
    } else {
        SemanticQueryQuality::partial(format!(
            "{operation} returned a non-complete semantic outcome"
        ))
    }
}

fn proof_from_query_quality(quality: &SemanticQueryQuality) -> ProofStatus {
    quality
        .proof_reason
        .as_ref()
        .map_or(ProofStatus::Proven, |reason| {
            ProofStatus::Unproven(reason.to_string().into_boxed_str())
        })
}

fn completeness_from_query_quality(quality: &SemanticQueryQuality) -> EvidenceCompleteness {
    quality
        .completeness_reason
        .as_ref()
        .map_or(EvidenceCompleteness::Complete, |reason| {
            EvidenceCompleteness::Partial(reason.to_string().into_boxed_str())
        })
}

fn callback_invoked_formals(
    procedure: &ProcedureHandle,
    snapshot: &crate::analyzer::semantic::ValueFlowSnapshot,
) -> Vec<(CallSiteHandle, u32, SemanticQueryQuality)> {
    let semantics = procedure.semantics();
    let mut invocations = Vec::new();
    let mut seen = HashSet::default();
    for point in semantics.points() {
        for event in &point.events {
            let crate::analyzer::semantic::SemanticEffect::Invoke { call_site } = event.effect
            else {
                continue;
            };
            let Some(evidence) = semantics.evidence_row(event.evidence) else {
                continue;
            };
            if !matches!(evidence.proof, ProofStatus::Proven)
                || !matches!(evidence.completeness, EvidenceCompleteness::Complete)
            {
                continue;
            }
            let Some(call) = procedure.call_site_handle(call_site) else {
                continue;
            };
            let Some(call_row) = semantics.call_site(call_site) else {
                continue;
            };
            let callee = procedure
                .value_handle(call_row.callee)
                .expect("validated callback invocation callee is a live value");
            let start = ValueFlowEndpoint::for_value(callee);
            let mut pending = vec![start];
            let mut visited = HashSet::default();
            let mut ordinals = HashSet::default();
            while let Some(endpoint) = pending.pop() {
                if !visited.insert(endpoint.clone()) {
                    continue;
                }
                if let ValueFlowEndpoint::Port(port) = &endpoint
                    && let ProcedurePortKind::Parameter { ordinal } = port.kind()
                {
                    ordinals.insert(ordinal);
                }
                for relation in snapshot.relations().iter().filter(|relation| {
                    relation.target == endpoint
                        && relation.is_proven_complete()
                        && matches!(
                            relation.kind,
                            ValueFlowRelationKind::Assignment | ValueFlowRelationKind::Parameter
                        )
                        && relation
                            .transfer
                            .is_none_or(|transfer| transfer.preserves_runtime_class())
                }) {
                    pending.push(relation.source.clone());
                }
            }
            let invoke_quality =
                quality_for_oracle_evidence(&evidence.proof, &evidence.completeness);
            for ordinal in ordinals {
                if seen.insert((call.clone(), ordinal)) {
                    invocations.push((call.clone(), ordinal, invoke_quality.clone()));
                }
            }
        }
    }
    invocations
}

impl<'a> SemanticQueryContext<'a> {
    pub(super) fn lock_cancellation(&self) -> &CancellationToken {
        self.cancellation.unwrap_or(&self.uncancelled)
    }

    pub(super) fn lock_work_failure(
        &mut self,
        file: &ProjectFile,
        error: crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError<ProgramPointId>,
    ) {
        use crate::analyzer::semantic::cfg_algorithms::CfgAlgorithmError;
        let cause = match error {
            CfgAlgorithmError::Cancelled { .. } => DerivationExecutionCause::Cancelled,
            CfgAlgorithmError::ExceededBudget(_) => DerivationExecutionCause::Budget,
            CfgAlgorithmError::InvalidNode(_) => unreachable!("ledger visits have no graph node"),
        };
        self.join_reuse(EXECUTION_DEPENDENT);
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            Incompleteness::Operational(cause),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            &format!("locks_held_at discovery work refused: {error:?}"),
        );
    }

    /// Dual write while the ambient channel still decides: mark the active
    /// captures and join the dependence into this context's verdict.
    #[track_caller]
    pub(super) fn mark_execution_dependent(&mut self) {
        self.workspace.analyzer().mark_execution_dependent();
        self.join_reuse(EXECUTION_DEPENDENT);
    }

    /// Join a dependence that a caller marked on its own analyzer receiver.
    pub(super) fn join_reuse(&mut self, verdict: ReuseVerdict) {
        self.reuse.join_in(verdict);
        self.reuse_causes |= verdict.cause_bit();
    }

    pub(super) fn reuse_holds_for_request(&self) -> bool {
        let channels = brokk_bifrost_core::analyzer::memo_attribution::ReadChannels {
            explicit_verdict: self.reuse(),
            verdict_causes: self.reuse_causes,
            ..Default::default()
        };
        !channels.bound_to_execution()
    }

    /// This context's verdict joined with its row families'.
    pub(super) fn reuse(&self) -> ReuseVerdict {
        self.reuse
            .join(self.typestate.reuse)
            .join(self.value_flow.reuse)
            .join(self.taint.reuse)
            .join(self.type_flow.reuse)
    }

    pub(super) fn cancellation(&self) -> &CancellationToken {
        self.cancellation.unwrap_or(&self.uncancelled)
    }

    pub(super) fn analyzer(&self) -> &'a dyn crate::analyzer::IAnalyzer {
        #[cfg(test)]
        if let Some(analyzer) = self.analyzer_override {
            return analyzer;
        }
        self.workspace.analyzer()
    }

    /// The ICFG provider bound to this query's workspace and its captured
    /// active-model snapshot, so a derived row family dispatches calls with
    /// the same authority as the semantic rows.
    pub(super) fn icfg_provider(&self) -> crate::analyzer::semantic::WorkspaceIcfgProvider<'a> {
        crate::analyzer::semantic::WorkspaceIcfgProvider::with_semantic_model_input(
            self.workspace,
            self.semantic_model_input.clone(),
        )
    }

    /// Run one provider call under this query's shared semantic budget,
    /// cancellation token and artifact lease window.
    pub(super) fn with_semantic_request<R>(
        &mut self,
        run: impl FnOnce(&mut SemanticRequest<'_>) -> R,
    ) -> R {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        run(&mut request)
    }

    /// The query value of a procedure that a provider named by handle. The
    /// handle must come from the same artifact allocation this query
    /// materializes; a stale one is refused.
    pub(super) fn procedure_value_of_handle(
        &mut self,
        handle: &ProcedureHandle,
    ) -> Option<SemanticProcedureValue> {
        let file =
            super::witness_projection::locator_file(self.workspace, handle.semantics().locator());
        let (artifact, source, quality) = self.materialize(&file).ok()?;
        if artifact.key() != handle.artifact().key() {
            self.push_source_generation_changed(&file);
            return None;
        }
        Some(SemanticProcedureValue {
            handle: handle.clone(),
            file,
            source,
            quality,
        })
    }

    /// Re-acquire a procedure from its handle-free key through the shared
    /// artifact cache. A changed revision refuses the key.
    pub(super) fn procedure_value_of_key(
        &mut self,
        file: &ProjectFile,
        key: &brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
    ) -> Option<SemanticProcedureValue> {
        let (artifact, source, quality) = self.materialize(file).ok()?;
        if artifact.key() != &key.0 {
            self.push_source_generation_changed(file);
            return None;
        }
        let handle = self.select_procedure(file, artifact.procedure_handle(key.1)?)?;
        if handle.durable_key() != *key {
            return None;
        }
        Some(SemanticProcedureValue {
            handle,
            file: file.clone(),
            source,
            quality,
        })
    }

    /// The workspace declaration a procedure names, when one aligns with its
    /// locator.
    pub(super) fn procedure_definition(
        &self,
        procedure: &SemanticProcedureValue,
    ) -> Option<crate::analyzer::CodeUnit> {
        self.definition_for_locator(procedure.handle.semantics().locator())
    }

    /// The request's retention owner for source-site admission.
    pub(super) fn site_admission(&self) -> brokk_bifrost_analysis::site_context::SiteAdmission<'_> {
        brokk_bifrost_analysis::site_context::SiteAdmission::new(Some(
            self.workspace.retention_budget(),
        ))
    }

    pub(super) fn prefetch_call_bindings(
        &self,
        bindings: &mut crate::analyzer::usages::call_relations::CallBindingCache,
        candidates: impl IntoIterator<Item = (ProjectFile, crate::analyzer::Range)>,
    ) -> crate::analyzer::store::Result<()> {
        let _models = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            self.workspace.analyzer(),
            self.semantic_model_input.clone(),
        );
        bindings.prefetch_missing_selected_call_targets(
            self.workspace,
            candidates,
            self.cancellation,
        )
    }

    pub(super) fn prefetch_call_bindings_with_receipts(
        &self,
        bindings: &mut crate::analyzer::usages::call_relations::CallBindingCache,
        candidates: impl IntoIterator<Item = (ProjectFile, crate::analyzer::Range)>,
    ) -> Option<(
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
        brokk_bifrost_analysis::analyzer::i_analyzer::QueryReadReceipt,
    )> {
        let _models = crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
            self.workspace.analyzer(),
            self.semantic_model_input.clone(),
        );
        bindings.prefetch_selected_call_targets_with_receipts(
            self.workspace,
            candidates,
            self.cancellation,
        )
    }

    /// Resolve one exact runtime keyed read through the workspace oracle while
    /// charging this query's shared semantic budget and cancellation token.
    pub(super) fn runtime_keyed_read_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        filter: &RuntimeKeyedReadFilter,
    ) -> Result<
        SemanticOutcome<RuntimeKeyedReadResult>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        let outcome = crate::analyzer::semantic::WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            self.workspace,
            self.semantic_model_input.clone(),
            DispatchHints::empty(),
        )
        .runtime_keyed_read_at_source(file, range, filter, &mut request);
        if let Ok(outcome) = &outcome {
            if matches!(outcome, SemanticOutcome::Cancelled { .. }) {
                self.report_cancelled_outcome(file, "semantic keyed-read analysis was cancelled");
            } else {
                self.report_incomplete_outcome(outcome, file, "keyed-read result", false);
            }
        }
        outcome
    }

    #[cfg(test)]
    pub(super) fn new(
        workspace: &'a WorkspaceAnalyzer,
        cancellation: Option<&'a CancellationToken>,
        limits: CodeQuerySemanticLimits,
    ) -> Self {
        let semantic_model_input = SemanticModelInput::capture(workspace.analyzer());
        Self::new_with_analysis(
            workspace,
            cancellation,
            limits,
            super::CodeQueryTypestateLimits::default(),
            super::CodeQueryValueFlowLimits::default(),
            super::CodeQueryTaintLimits::default(),
            0,
            None,
            semantic_model_input,
            None,
            None,
            super::type_flow::CodeQueryRootAllotment::from_execution_limits(
                &super::CodeQueryExecutionLimits {
                    semantic: limits,
                    ..Default::default()
                },
            ),
            ExecutionMemoryBudget::unlimited(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_with_analysis(
        workspace: &'a WorkspaceAnalyzer,
        cancellation: Option<&'a CancellationToken>,
        limits: CodeQuerySemanticLimits,
        typestate_limits: super::CodeQueryTypestateLimits,
        value_flow_limits: super::CodeQueryValueFlowLimits,
        taint_limits: super::CodeQueryTaintLimits,
        workspace_generation: u64,
        analysis_context: Option<&'a QueryAnalysisContext>,
        semantic_model_input: SemanticModelInput,
        value_flow_cache: Option<brokk_bifrost_flow_lib::value_flow::provider::ValueFlowCache>,
        type_flow_summaries: Option<brokk_bifrost_flow_lib::engine::TypeFlowSummaryPartitions>,
        root_allotment: super::type_flow::CodeQueryRootAllotment,
        memory_budget: Arc<ExecutionMemoryBudget>,
    ) -> Self {
        debug_assert!(limits.all_positive());
        let budget = SemanticBudget::new(semantic_budget_limits(limits))
            .expect("CodeQuery semantic limits are positive");
        Self::new_with_budget(
            workspace,
            cancellation,
            limits,
            typestate_limits,
            value_flow_limits,
            taint_limits,
            workspace_generation,
            analysis_context,
            semantic_model_input,
            value_flow_cache,
            type_flow_summaries,
            root_allotment,
            budget,
            None,
            None,
            memory_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_with_parent_scope(
        workspace: &'a WorkspaceAnalyzer,
        cancellation: Option<&'a CancellationToken>,
        limits: CodeQuerySemanticLimits,
        typestate_limits: super::CodeQueryTypestateLimits,
        value_flow_limits: super::CodeQueryValueFlowLimits,
        taint_limits: super::CodeQueryTaintLimits,
        workspace_generation: u64,
        analysis_context: Option<&'a QueryAnalysisContext>,
        semantic_model_input: SemanticModelInput,
        value_flow_cache: Option<brokk_bifrost_flow_lib::value_flow::provider::ValueFlowCache>,
        type_flow_summaries: Option<brokk_bifrost_flow_lib::engine::TypeFlowSummaryPartitions>,
        parent_scope: &SemanticBudgetScopeSnapshot,
        child_semantic_limits: SemanticWork,
        root_allotment: super::type_flow::CodeQueryRootAllotment,
        execution_before: SemanticExecutionBudgetSnapshot,
        execution_child: SemanticExecutionBudget,
        artifact_leases: SemanticArtifactLeaseSnapshot,
        memory_budget: Arc<ExecutionMemoryBudget>,
    ) -> Self {
        // Every continuation is carved from what its parent has left.
        let budget = SemanticBudget::new_carved_child(child_semantic_limits, parent_scope);
        Self::new_with_budget(
            workspace,
            cancellation,
            limits,
            typestate_limits,
            value_flow_limits,
            taint_limits,
            workspace_generation,
            analysis_context,
            semantic_model_input,
            value_flow_cache,
            type_flow_summaries,
            root_allotment,
            budget,
            Some((execution_before, execution_child)),
            Some(artifact_leases),
            memory_budget,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_budget(
        workspace: &'a WorkspaceAnalyzer,
        cancellation: Option<&'a CancellationToken>,
        limits: CodeQuerySemanticLimits,
        typestate_limits: super::CodeQueryTypestateLimits,
        value_flow_limits: super::CodeQueryValueFlowLimits,
        taint_limits: super::CodeQueryTaintLimits,
        workspace_generation: u64,
        analysis_context: Option<&'a QueryAnalysisContext>,
        semantic_model_input: SemanticModelInput,
        value_flow_cache: Option<brokk_bifrost_flow_lib::value_flow::provider::ValueFlowCache>,
        type_flow_summaries: Option<brokk_bifrost_flow_lib::engine::TypeFlowSummaryPartitions>,
        root_allotment: super::type_flow::CodeQueryRootAllotment,
        budget: SemanticBudget,
        receipt_execution: Option<(SemanticExecutionBudgetSnapshot, SemanticExecutionBudget)>,
        artifact_leases: Option<SemanticArtifactLeaseSnapshot>,
        memory_budget: Arc<ExecutionMemoryBudget>,
    ) -> Self {
        let promote_artifact_windows = artifact_leases.is_some();
        let artifact_leases = artifact_leases.unwrap_or_else(|| {
            SemanticArtifactLeaseSet::new_with_memory_budget(
                limits.max_retained_bytes,
                memory_budget.clone(),
            )
            .snapshot()
        });
        let mut selected_pattern_heap = RetainedHeap::default();
        artifact_leases.census_owners(|owner| {
            if let Some(proof) = owner.downcast_ref::<SelectedPatternObservation>() {
                selected_pattern_heap.arc(owner, |_, heap| proof.retained_heap(heap));
            }
        });
        let mut artifact_leases = artifact_leases
            .restrict_to(limits.max_retained_bytes)
            .into_child();
        let artifact_lease_bytes = artifact_leases.retained_bytes();
        let initial_artifact_lease_error = {
            let preflight = artifact_leases.begin_precharged_window(0);
            let error = preflight.overflow();
            preflight.discard();
            error
        };
        let budget = budget.with_execution_memory(memory_budget.clone());
        let resident_refusal_scope = Arc::new(
            brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope::default(),
        );
        if artifact_leases
            .held_artifacts()
            .into_iter()
            .any(|artifact| crate::analyzer::semantic::artifact_resident_refused(&artifact))
        {
            brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope::current()
                .unwrap_or_else(|| resident_refusal_scope.clone())
                .record();
            memory_budget.mark_scoped_replay_peak_unproven();
        }
        Self {
            barrier_out_at_sinks: false,
            #[cfg(test)]
            analyzer_override: None,
            workspace,
            cancellation,
            uncancelled: CancellationToken::default(),
            python_stdlib_unavailable_reason: None,
            limits,
            typestate_limits,
            value_flow_limits,
            taint_limits,
            workspace_generation,
            analysis_context,
            semantic_model_input,
            budget,
            cache: HashMap::default(),
            diagnostics: Vec::new(),
            diagnostics_generation: 0,
            exhausted_reasons: HashMap::default(),
            lock_incomplete_events: 0,
            lock_diagnostic_capture: None,
            lock_memo: super::locks::LockMemo::new(workspace.retention_budget()),
            recursion_memo: super::self_recursion::RecursionMemo::new(workspace.retention_budget()),
            reporting: SemanticReportingState::default(),
            attempts: 0,
            receipt_execution,
            artifact_leases,
            artifact_window: None,
            artifact_window_file: None,
            initial_artifact_lease_error,
            promote_artifact_windows,
            selected_pattern_heap: Some(selected_pattern_heap),
            materialized_files: HashSet::default(),
            admitted_files: HashSet::default(),
            pinned_artifact_keys: HashMap::default(),
            pinned_downstream_row_holders: 0,
            cache_hits: 0,
            active_retained_bytes: 0,
            active_reservation: MemoryReservation::new(memory_budget.clone()),
            memory_budget,
            active_transient_bytes: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            active_artifacts: HashMap::default(),
            guarded_paths_retained_bytes: 0,
            contract_case_identities: None,
            peak_retained_bytes: artifact_lease_bytes,
            resident_refusal_scope,
            resident_refused: false,
            file_admission_needs: HashMap::default(),
            call_binding_proof_armed: Arc::default(),
            retained_capacity_refusals: 0,
            other_retained_refusals: 0,
            traversal_steps: 0,
            indexed_source_identities: CaptureScopedMemo::default(),
            source_call_indexes: CaptureScopedMemo::default(),
            rust_dispatch_topology_coverage: CaptureScopedMemo::default(),
            prepared_source_dispatch: CaptureScopedMemo::default(),
            cpp_batch_loss: Default::default(),
            budget_exhausted: false,
            semantic_limit_reached: false,
            guard_bindings: None,
            reuse: ReuseVerdict::Content,
            reuse_causes: 0,
            effect_work: super::CodeQueryEffectWork::default(),
            typestate: TypestateQueryState::default(),
            value_flow: ValueFlowQueryState::default(),
            lock_cfg_budget: Default::default(),
            taint: TaintQueryState::default(),
            type_flow: super::type_flow::TypeFlowQueryState::new(
                value_flow_cache.unwrap_or_default(),
                type_flow_summaries.unwrap_or_default(),
                root_allotment,
            ),
        }
    }

    pub(super) fn set_root_memo(&mut self, memo: Option<super::TypeFlowRootMemo>) {
        self.type_flow.set_root_memo(memo);
    }

    pub(super) fn set_guard_bindings(
        &mut self,
        guard_bindings: Option<Arc<dyn super::MatchGuardBindingSource>>,
    ) {
        self.guard_bindings = guard_bindings;
    }

    pub(super) fn cfg(&mut self) -> CfgQueryAdapter<'_, 'a> {
        CfgQueryAdapter { context: self }
    }

    /// The declaration overlay paired with the procedure-summary activation
    /// snapshot used by this query. Returning the owned `Arc` lets a caller
    /// retain the exact activation while continuing to materialize semantic
    /// rows through this mutable context.
    pub(super) fn semantic_model_overlay(&self) -> Option<Arc<SemanticModelOverlay>> {
        let analyzer = self.workspace.analyzer();
        let _scope = analyzer
            .active_query_semantic_model_overlay()
            .is_none()
            .then(|| {
                crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
                    analyzer,
                    self.semantic_model_input.clone(),
                )
            });
        self.workspace
            .analyzer()
            .semantic_model_overlay_read()
            .published()
    }

    /// Require the whole Python standard-library declaration surface before a
    /// query can claim an exhaustive absence relation. Individual
    /// workspace-only proofs remain sound without the pack, but empty seed
    /// enumeration must not hide missing capability coverage for selected
    /// Python files.
    ///
    /// A reviewed pack that models a few standard-library members publishes a
    /// surface too, and so does one that claims `Complete` over its own few
    /// members. Only a stub-produced pack for the resolved toolchain
    /// answers a question about every Python declaration; the snapshot
    /// assessment names why the active packs do not.
    pub(super) fn require_python_absent_member_declaration_surface(&mut self, file: &ProjectFile) {
        // The snapshot memoizes the verdict; the reason is rendered once.
        if self
            .semantic_model_input
            .snapshot()
            .is_some_and(|snapshot| snapshot.python_stdlib_declaration_surface_qualifies())
        {
            return;
        }
        let reason = self
            .python_stdlib_unavailable_reason
            .get_or_insert_with(|| {
                self.semantic_model_input.snapshot().map_or_else(
                    || "no semantic-model snapshot is active".to_owned(),
                    |snapshot| {
                        snapshot
                            .python_stdlib_declaration_surface()
                            .unavailable_reason(None)
                    },
                )
            })
            .clone();
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
            Incompleteness::Content,
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            &format!(
                "python absent-member analysis requires a Python standard-library \
                 declaration surface: {reason}"
            ),
        );
    }

    pub(super) fn exact_object_identity(
        &mut self,
        value: ValueHandle,
        point: ProgramPointHandle,
    ) -> Result<ExactObjectIdentity, &'static str> {
        let query = ValueAtPoint::new(
            value,
            point,
            ObservationPhase::BeforeEffects,
            OracleCallContext::empty(),
        )
        .expect("detached transfer value and call point share one procedure");
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        let outcome = self
            .workspace
            .semantic_oracle_provider()
            .pointees(&query, &mut request)
            .map_err(|_| "heap_provider_failed")?;
        let Some(result) = outcome.available_value() else {
            return Err("heap_result_unavailable");
        };
        if !outcome.is_complete() || !result.objects().coverage().is_exhaustive() {
            return Err("object_set_open");
        }
        let [candidate] = result.objects().candidates() else {
            return Err(if result.objects().candidates().is_empty() {
                "object_identity_absent"
            } else {
                "object_identity_ambiguous"
            });
        };
        if !candidate.is_proven_complete() {
            return Err("object_identity_unproven");
        }
        let object = candidate.value();
        Ok(ExactObjectIdentity {
            id: brokk_bifrost_flow_api::typestate::binding::TypestateObjectKey::for_object(object)
                .public_canonical_rendering(),
            cardinality: match object.cardinality() {
                crate::analyzer::semantic::ObjectCardinality::Singleton => "singleton",
                crate::analyzer::semantic::ObjectCardinality::Summary => "summary",
                crate::analyzer::semantic::ObjectCardinality::Unknown => "unknown",
            },
        })
    }

    /// Remove one file's retained syntax from the query cache and release its
    /// bytes from the active retention total.
    fn take_prepared_source_dispatch(
        &mut self,
        file: &ProjectFile,
    ) -> Option<PreparedSourceDispatchCache<'a>> {
        let position = self
            .prepared_source_dispatch
            .read(&memo_attribution(self.workspace.analyzer()), |prepared| {
                prepared.iter().position(|prepared| &prepared.file == file)
            })?;
        let prepared = self
            .prepared_source_dispatch
            .read_mut(&memo_attribution(self.workspace.analyzer()), |prepared| {
                prepared.remove(position)
            });
        self.unaccount_prepared_source_dispatch(&prepared);
        Some(prepared)
    }

    fn unaccount_prepared_source_dispatch(&mut self, prepared: &PreparedSourceDispatchCache<'a>) {
        assert!(
            prepared.retained_bytes > 0,
            "only an initialized dispatch session enters the retained cache"
        );
        assert_eq!(
            prepared.session.retained_bytes(),
            prepared.retained_bytes,
            "a retained dispatch session keeps one exact syntax footprint"
        );
        self.active_retained_bytes = self
            .active_retained_bytes
            .checked_sub(prepared.retained_bytes)
            .expect("prepared dispatch bytes are included in active retention");
        self.active_reservation.release(prepared.retained_bytes);
    }

    /// Drop every retained file's syntax. Retained syntax is optional, so any
    /// mandatory row, lease, or budget decision may displace all of it.
    fn evict_prepared_source_dispatch(&mut self) {
        for prepared in self
            .prepared_source_dispatch
            .read_mut(&memo_attribution(self.workspace.analyzer()), std::mem::take)
        {
            self.unaccount_prepared_source_dispatch(&prepared);
        }
    }

    fn try_retain_prepared_source_dispatch(
        &mut self,
        file: ProjectFile,
        mut session: PreparedSourceDispatchSession<'a>,
        expected_syntax_bytes: Option<usize>,
    ) {
        if let Some(expected) = expected_syntax_bytes {
            assert_eq!(
                session.retained_syntax_bytes(),
                expected,
                "serial dispatch does not replace its frozen syntax snapshot"
            );
        }
        if self
            .artifact_window
            .as_ref()
            .is_some_and(|window| window.overflow().is_some())
        {
            return;
        }
        let mut retained_bytes = session.retained_bytes();
        if retained_bytes == 0 {
            return;
        }
        if self
            .probe_active_retained_bytes_without_eviction(retained_bytes)
            .is_err()
        {
            session.discard_optional_retention();
            retained_bytes = session.retained_bytes();
            if retained_bytes == 0
                || retained_bytes
                    > self
                        .limits
                        .max_retained_bytes
                        .saturating_sub(self.physical_retained_bytes())
                || !self.try_active_retained_bytes_fit(retained_bytes)
            {
                return;
            }
        }
        self.record_active_retained_bytes(retained_bytes);
        self.prepared_source_dispatch.read_mut(
            &memo_attribution(self.workspace.analyzer()),
            |prepared| {
                prepared.push(PreparedSourceDispatchCache {
                    file,
                    session,
                    retained_bytes,
                })
            },
        );
        if self
            .prepared_source_dispatch
            .read(&memo_attribution(self.workspace.analyzer()), Vec::len)
            > PREPARED_SOURCE_DISPATCH_FILE_CAP
        {
            let evicted = self
                .prepared_source_dispatch
                .read_mut(&memo_attribution(self.workspace.analyzer()), |prepared| {
                    prepared.remove(0)
                });
            self.unaccount_prepared_source_dispatch(&evicted);
        }
    }

    fn run_prepared_dispatch_at_source(
        &mut self,
        file: ProjectFile,
        mut session: PreparedSourceDispatchSession<'a>,
        range: crate::analyzer::Range,
        expected_syntax_bytes: Option<usize>,
        capture_callee_binding: bool,
    ) -> Result<
        SemanticOutcome<crate::analyzer::semantic::workspace_oracle::SourceDispatchResult>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        assert!(
            self.prepared_source_dispatch.read(
                &memo_attribution(self.workspace.analyzer()),
                |prepared| prepared
                    .iter()
                    .all(|cached| !cached.session.has_definition_operation())
            ),
            "release the previous file operation before resolving the next file"
        );
        session.enable_definition_operation_reuse();
        if capture_callee_binding {
            session.capture_callee_binding();
        }
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        let outcome = session.resolve_at_source_recorded(range, &mut request);
        drop(request);
        let cancelled = cancellation.is_cancelled();
        if let Some(cause) = outcome
            .as_ref()
            .ok()
            .and_then(source_dispatch_outcome_cause)
        {
            let reuse = crate::analyzer::i_analyzer::execution_dependent(self.workspace.analyzer());
            self.join_reuse(reuse);
            // An outer budget stop is reported by the projection using its
            // actual exceeded limit. Other typed stops need a diagnostic here
            // even when no projected rows survive.
            if !matches!(&outcome, Ok(SemanticOutcome::ExceededBudget { .. })) {
                let code = dispatch_execution_diagnostic_code(cause);
                if cause == DerivationExecutionCause::Budget {
                    self.budget_exhausted = true;
                }
                self.push_diagnostic(
                    code,
                    Incompleteness::Operational(cause),
                    CodeQueryDiagnosticImpact::Incomplete,
                    &file,
                    "dispatch could not complete its selected definition lookup",
                );
            }
        }
        if outcome.is_err()
            || cancelled
            || matches!(
                &outcome,
                Ok(SemanticOutcome::Cancelled { .. } | SemanticOutcome::ExceededBudget { .. })
            )
        {
            session.release_definition_operation();
        } else if self.artifact_window_fits(&file) {
            self.record_rust_dispatch_topology(&file, &session);
        }
        self.try_retain_prepared_source_dispatch(file, session, expected_syntax_bytes);
        outcome
    }

    /// Close reader-backed file operations before yielding to another step.
    pub(super) fn release_definition_operations(&mut self) {
        self.prepared_source_dispatch.read_mut(
            &memo_attribution(self.workspace.analyzer()),
            |prepared| {
                for cached in prepared {
                    cached.session.release_definition_operation();
                }
            },
        );
    }

    fn prepared_dispatch_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        capture_callee_binding: bool,
    ) -> Option<
        Result<
            SemanticOutcome<crate::analyzer::semantic::workspace_oracle::SourceDispatchResult>,
            crate::analyzer::semantic::SemanticProviderError,
        >,
    > {
        let cached = self.take_prepared_source_dispatch(file)?;
        // The prepared session replays the range answer. Its admitted
        // artifact outcome is separate evidence for this consumer.
        if let Some(CachedSemanticMaterialization::Outcome { outcome, .. }) =
            self.cached_materialization(file).cloned()
        {
            if let Some(artifact) = outcome.available_value() {
                self.budget.observe_consumed_artifact(artifact);
            }
            if !outcome.is_complete() {
                self.publish_outcome_diagnostics(file, &outcome, false);
            }
        }
        let PreparedSourceDispatchCache {
            file: prepared_file,
            session,
            ..
        } = cached;
        let syntax_bytes = session.retained_syntax_bytes();
        Some(self.run_prepared_dispatch_at_source(
            prepared_file,
            session,
            range,
            Some(syntax_bytes),
            capture_callee_binding,
        ))
    }

    /// Open a dispatch session over one materialized file, resolve the range
    /// through it, and retain its parsed syntax for the file's later call
    /// sites in this query. The session is the only route to the exact source
    /// dispatch path, so a file's source is parsed and charged once per
    /// retained session rather than once per call site.
    fn begin_prepared_dispatch_at_source(
        &mut self,
        file: &ProjectFile,
        materialized: SemanticOutcome<Arc<SemanticArtifact>>,
        range: crate::analyzer::Range,
        capture_callee_binding: bool,
    ) -> Result<
        SemanticOutcome<crate::analyzer::semantic::workspace_oracle::SourceDispatchResult>,
        crate::analyzer::semantic::SemanticProviderError,
    > {
        let oracle = self.workspace.semantic_oracle_provider();
        let mut prepared = oracle.prepare_source_dispatch_session_in_artifact(materialized);
        prepared.track_cpp_batch_loss(self.cpp_batch_loss.clone());
        self.run_prepared_dispatch_at_source(
            file.clone(),
            prepared,
            range,
            None,
            capture_callee_binding,
        )
    }

    /// Bounded dispatch for one exact source position.
    ///
    /// The answer is the workspace oracle's own, projected into the row
    /// vocabulary without re-deriving anything. Materialization runs through
    /// this context first so the query's file and retained-byte budgets stay
    /// authoritative and one file reports one diagnostic. The exact cached
    /// materialization is then passed to the oracle, which shares this
    /// context's semantic budget and cancellation token without charging the
    /// artifact again.
    ///
    /// The result is total: a gate, a provider failure, or an interrupted
    /// dispatch still returns a typed answer, because the mandatory outcome
    /// row must exist for every input site.
    /// Carry the oracle's exact receiver preparation into scalar mutation
    /// effects without inferring method kind from an open selector row.
    pub(super) fn reference_receiver_calls(
        &mut self,
        file: &ProjectFile,
        procedure: &crate::analyzer::semantic::ProcedureHandle,
    ) -> Vec<crate::analyzer::semantic::CallSiteId> {
        let procedure_id = procedure_wire_id(procedure);
        let mut calls = Vec::new();
        let mut execution_dependent = false;
        let mut step = 0_usize;
        for call in procedure.semantics().call_sites() {
            step = step.wrapping_add(1);
            if self
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                execution_dependent = true;
                break;
            }
            if call.member_selection.is_none() {
                continue;
            }
            let Some(source) = procedure.semantics().source_mapping(call.source) else {
                continue;
            };
            let span = source.locator.anchor().span();
            let range = crate::analyzer::Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            };
            let (answer, dispatch_incompleteness) = self.dispatch_at_source_with_cause(file, range);
            if crate::cancellation::optional_is_cancelled(self.cancellation)
                || dispatch_incompleteness
                    == Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            {
                execution_dependent = true;
                break;
            }
            if dispatch_incompleteness.execution_cause().is_some() {
                execution_dependent = true;
            }
            let mut saw_matching = false;
            let mut all_reference = true;
            let mut cancelled = false;
            for context in &answer.call_contexts {
                if crate::cancellation::is_cancelled_at_checkpoint(self.cancellation, step) {
                    cancelled = true;
                    break;
                }
                step = step.wrapping_add(1);
                if context.procedure_id == procedure_id {
                    saw_matching = true;
                    all_reference &= context.member_receiver_preparation
                        == Some(crate::analyzer::semantic::MemberReceiverPreparation::Reference);
                }
            }
            if cancelled {
                execution_dependent = true;
                break;
            }
            if saw_matching && all_reference {
                calls.push(call.id);
            }
        }
        if execution_dependent {
            self.mark_execution_dependent();
        }
        calls
    }

    pub(super) fn dispatch_at_source_with_cause(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
    ) -> (super::dispatch::DispatchSiteAnswer, Incompleteness) {
        self.dispatch_at_source_with_cause_inner(file, range, false)
    }

    /// As [`Self::dispatch_at_source_with_cause`], additionally retaining the
    /// exact callee-token answer the dispatch already resolved. Only the
    /// `call-sites-from` producer consumes it (for `static_call_proof`);
    /// every other operator keeps the plain entry point and pays nothing.
    pub(super) fn dispatch_at_source_with_cause_and_binding(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
    ) -> (super::dispatch::DispatchSiteAnswer, Incompleteness) {
        self.dispatch_at_source_with_cause_inner(file, range, true)
    }

    fn dispatch_at_source_with_cause_inner(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        capture_callee_binding: bool,
    ) -> (super::dispatch::DispatchSiteAnswer, Incompleteness) {
        use super::dispatch::{DispatchSiteAnswer, DispatchStatus};

        // Release before materializing the next file: materialization may publish.
        self.prepared_source_dispatch.read_mut(
            &memo_attribution(self.workspace.analyzer()),
            |prepared| {
                for cached in prepared {
                    if &cached.file != file {
                        cached.session.release_definition_operation();
                    }
                }
            },
        );
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.release_definition_operations();
            return (
                DispatchSiteAnswer::interrupted(DispatchStatus::Cancelled, None, None),
                Incompleteness::Operational(DerivationExecutionCause::Cancelled),
            );
        }
        let outcome = match self.prepared_dispatch_at_source(file, range, capture_callee_binding) {
            Some(outcome) => outcome,
            None => {
                if self
                    .cancellation
                    .is_some_and(crate::cancellation::CancellationToken::is_cancelled)
                {
                    return (
                        DispatchSiteAnswer::interrupted(DispatchStatus::Cancelled, None, None),
                        Incompleteness::Operational(DerivationExecutionCause::Cancelled),
                    );
                }
                if !self.initial_artifact_leases_fit(file) {
                    return (
                        DispatchSiteAnswer::interrupted(DispatchStatus::ExceededBudget, None, None),
                        Incompleteness::Operational(DerivationExecutionCause::Budget),
                    );
                }
                if let Err(refusal) = self.materialize(file) {
                    let (outcome, unsupported) = self.materialization_gate(file);
                    return (
                        DispatchSiteAnswer::interrupted(outcome, unsupported, None),
                        refusal.cause(),
                    );
                }
                let materialized = match self.cached_materialization(file) {
                    Some(CachedSemanticMaterialization::Outcome { outcome, .. }) => outcome.clone(),
                    _ => {
                        unreachable!("successful semantic materialization is cached as an outcome")
                    }
                };

                self.begin_prepared_dispatch_at_source(
                    file,
                    materialized,
                    range,
                    capture_callee_binding,
                )
            }
        };
        let artifact_window_fits = self.artifact_window_fits(file);
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(crate::analyzer::semantic::SemanticProviderError::Memory(exceeded)) => {
                self.budget_exhausted = true;
                self.push_lease_refusal(file, SemanticArtifactLeaseError::Memory(exceeded));
                return (
                    DispatchSiteAnswer::interrupted(DispatchStatus::ExceededBudget, None, None),
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                );
            }
            Err(error) => {
                if !artifact_window_fits {
                    return (
                        DispatchSiteAnswer::interrupted(DispatchStatus::ExceededBudget, None, None),
                        Incompleteness::Operational(DerivationExecutionCause::Budget),
                    );
                }
                // The provider could not analyze this file, which says nothing
                // about its content: the diagnostic carries the same operational
                // cause as the dispatch answer returned beside it, so no
                // reader can treat the gap as a content finding.
                let reason = error.to_string();
                let refusal = ArtifactUnavailable::from_provider_error(&error);
                self.push_diagnostic(
                    refusal.code,
                    refusal.cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &reason,
                );
                return (
                    DispatchSiteAnswer::interrupted(
                        if refusal == ArtifactUnavailable::BUDGET {
                            DispatchStatus::ExceededBudget
                        } else {
                            DispatchStatus::Unknown
                        },
                        None,
                        None,
                    ),
                    refusal.cause,
                );
            }
        };
        if !artifact_window_fits {
            return (
                DispatchSiteAnswer::interrupted(DispatchStatus::ExceededBudget, None, None),
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            );
        }

        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.release_definition_operations();
            return (
                DispatchSiteAnswer::interrupted(DispatchStatus::Cancelled, None, None),
                Incompleteness::Operational(DerivationExecutionCause::Cancelled),
            );
        }
        self.project_source_dispatch(file, outcome)
    }

    fn record_rust_dispatch_topology(
        &mut self,
        file: &ProjectFile,
        dispatch: &PreparedSourceDispatchSession<'_>,
    ) {
        if file.language() != Language::Rust {
            return;
        }
        let analyzer = self.workspace.analyzer();
        let attribution = memo_attribution(analyzer);
        let cached = self
            .rust_dispatch_topology_coverage
            .read(&attribution, |cache| cache.get(file).copied());
        let coverage = cached.map_or_else(
            || {
                let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
                use crate::analyzer::store::StoreError;
                if self.workspace.store().is_none() {
                    return Err(StoreError::new("Rust topology store unavailable"));
                }
                let read_coverage = || {
                    analyzer
                        .rust_dispatch_topology(file, cancellation)
                        .ok_or_else(|| StoreError::new("Rust analyzer unavailable"))?
                        .map_err(|cause| {
                            use crate::analyzer::semantic::derivation::UnavailableCause;
                            if cause == UnavailableCause::Cancelled {
                                StoreError::cancelled("Rust topology read cancelled")
                            } else {
                                StoreError::new(format!(
                                    "Rust topology selection unavailable: {cause:?}"
                                ))
                            }
                        })
                };
                // The live resolver frame remains available even if the file
                // session will exceed the retained budget and be discarded.
                let coverage = dispatch.with_definition_read_frame(read_coverage)?;
                self.rust_dispatch_topology_coverage
                    .read_mut(&attribution, |cache| {
                        cache.insert(file.clone(), coverage);
                    });
                Ok(coverage)
            },
            Ok,
        );
        let (code, cause, reason) = match coverage {
            Err(error) if error.is_cancelled() => {
                self.mark_execution_dependent();
                return;
            }
            Err(error) => {
                self.mark_execution_dependent();
                (
                    CodeQueryDiagnosticCode::SemanticProviderFailed,
                    Incompleteness::Operational(DerivationExecutionCause::Provider),
                    format!(
                        "Rust crate topology could not be read for {}: {}",
                        bounded_reason(&crate::path_utils::workspace_relative_slash_path(
                            file.rel_path(),
                        )),
                        bounded_reason(&error.to_string()),
                    ),
                )
            }
            Ok(coverage) => {
                let reason = match coverage {
                    RustDispatchTopologyCoverage::Complete => return,
                    RustDispatchTopologyCoverage::NoOwner => "has no selected owner",
                    RustDispatchTopologyCoverage::BroadIncomplete => "has broad_complete=false",
                    RustDispatchTopologyCoverage::UnavailableClaim => {
                        "is claimed by an unavailable target"
                    }
                };
                (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Content,
                    format!(
                        "Rust crate topology for {} {reason}",
                        bounded_reason(&crate::path_utils::workspace_relative_slash_path(
                            file.rel_path(),
                        )),
                    ),
                )
            }
        };
        self.push_diagnostic(
            code,
            cause,
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            &reason,
        );
    }

    /// The live call a durable call key names in `file`'s retained artifact,
    /// or `None` when the artifact is unavailable or no longer holds it.
    fn call_for_key(
        &mut self,
        file: &ProjectFile,
        call: &brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey,
    ) -> Option<crate::analyzer::semantic::CallSiteHandle> {
        let outcome = self.materialized_outcome(file).ok()?;
        let artifact = outcome.available_value()?;
        if artifact.key() != &call.0.0 {
            return None;
        }
        let procedure = artifact.procedure_handle(call.0.1)?;
        if procedure.durable_key() != call.0 {
            return None;
        }
        procedure.call_site_handle(call.1)
    }

    /// Run one oracle question about `call` under this query's semantic
    /// budget, cancellation and artifact window.
    fn with_call_oracle<T>(
        &mut self,
        file: &ProjectFile,
        call: &brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey,
        ask: impl FnOnce(
            &crate::analyzer::semantic::WorkspaceSemanticOracle<'a>,
            &crate::analyzer::semantic::CallSiteHandle,
            &mut SemanticRequest<'_>,
        )
            -> Result<SemanticOutcome<T>, crate::analyzer::semantic::SemanticProviderError>,
    ) -> Option<Result<SemanticOutcome<T>, crate::analyzer::semantic::SemanticProviderError>> {
        let handle = self.call_for_key(file, call)?;
        let oracle = crate::analyzer::semantic::WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            self.workspace,
            self.semantic_model_input.clone(),
            DispatchHints::empty(),
        );
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &collector {
            request = request.with_artifact_collector(collector);
        }
        Some(ask(&oracle, &handle, &mut request))
    }

    /// #12968: the formal parameter of `call`'s own procedure whose unchanged
    /// value is the call's receiver on every execution, through the shared
    /// identity-preserving walk. `None` when the call has no receiver, the
    /// walk refuses, or the question was interrupted.
    pub(super) fn receiver_parameter_origin(
        &mut self,
        file: &ProjectFile,
        call: &brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey,
    ) -> Option<u32> {
        let handle = self.call_for_key(file, call)?;
        // The walk reads only the call's own semantic artifact.
        self.workspace
            .analyzer()
            .record_read(crate::analyzer::ReadKey::semantic_artifact(
                handle.procedure().artifact().key(),
            ));
        let receiver = handle
            .procedure()
            .semantics()
            .call_site(handle.id())?
            .receiver?;
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        let outcome = crate::analyzer::semantic::workspace_oracle::dispatch::parameter_origin(
            handle.procedure(),
            receiver,
            &mut request,
        );
        match outcome {
            Ok(SemanticOutcome::Complete { value, .. }) => value,
            Ok(SemanticOutcome::Cancelled { .. } | SemanticOutcome::ExceededBudget { .. })
            | Err(_) => {
                self.mark_execution_dependent();
                None
            }
            Ok(_) => None,
        }
    }

    /// Whether the artifact window still fits after a contextual oracle
    /// question, which can materialize a callee's artifact. An overflow is a
    /// budget stop, reported once, never a content answer.
    fn contextual_window_fits(&mut self, file: &ProjectFile) -> bool {
        if self.artifact_window_fits(file) {
            return true;
        }
        self.budget_exhausted = true;
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticBudgetExhausted,
            Incompleteness::Operational(DerivationExecutionCause::Budget),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            "a receiver-context question exceeded its artifact window",
        );
        false
    }

    /// #12968: the classes the entering call `call` in `file` proves for the
    /// formal parameters of its unique callee, handle-free. `None` proves
    /// nothing; the incompleteness says whether that was content or an
    /// interrupted question.
    pub(super) fn argument_classes(
        &mut self,
        file: &ProjectFile,
        call: &brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey,
    ) -> (Option<ArgumentClassesAnswer>, Incompleteness) {
        let outcome = self.with_call_oracle(file, call, |oracle, call, request| {
            oracle.argument_classes_recorded(call, request)
        });
        if !self.contextual_window_fits(file) {
            return (
                None,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            );
        }
        let outcome = match outcome {
            None => return (None, Incompleteness::Content),
            Some(Err(_)) => {
                return (
                    None,
                    Incompleteness::Operational(DerivationExecutionCause::Provider),
                );
            }
            Some(Ok(outcome)) => outcome,
        };
        let incompleteness = Self::partial_outcome_code(&outcome).1;
        let answer = match outcome {
            SemanticOutcome::Complete {
                value: Some(answer),
                ..
            } => Some(ArgumentClassesAnswer {
                callee: answer.callee.durable_key(),
                classes: answer.classes,
            }),
            _ => None,
        };
        (answer, incompleteness)
    }

    /// #12968: dispatch of `call` in `file` under the hypothesis that its
    /// receiver holds an instance of `class`, projected exactly as
    /// [`Self::dispatch_at_source_with_cause`] projects ordinary dispatch.
    pub(super) fn conditional_dispatch(
        &mut self,
        file: &ProjectFile,
        call: &brokk_bifrost_flow_api::value_flow::model::DurableCallSiteKey,
        class: &str,
    ) -> (super::dispatch::DispatchSiteAnswer, Incompleteness) {
        use super::dispatch::{DispatchSiteAnswer, DispatchStatus};
        use crate::analyzer::semantic::workspace_oracle::source::{
            SourceOutcomeQuality, projected_source_coverage,
        };
        use crate::analyzer::semantic::{SourceDispatchObservation, SourceDispatchResult};
        let mut observed = None;
        let outcome = self.with_call_oracle(file, call, |oracle, call, request| {
            observed = Some(call.clone());
            oracle.resolve_call_with_receiver_class_recorded(call, class, request)
        });
        if !self.contextual_window_fits(file) {
            return (
                DispatchSiteAnswer::interrupted(DispatchStatus::ExceededBudget, None, None),
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            );
        }
        let (outcome, call) = match (outcome, observed) {
            (Some(Ok(outcome)), Some(call)) => (outcome, call),
            (Some(Err(_)), _) => {
                return (
                    DispatchSiteAnswer::interrupted(DispatchStatus::Unknown, None, None),
                    Incompleteness::Operational(DerivationExecutionCause::Provider),
                );
            }
            _ => {
                return (
                    DispatchSiteAnswer::interrupted(DispatchStatus::Unknown, None, None),
                    Incompleteness::Content,
                );
            }
        };
        let quality = SourceOutcomeQuality::from_outcome(&outcome);
        let outcome = outcome.map(|dispatch| SourceDispatchResult {
            coverage: projected_source_coverage(
                quality,
                dispatch.coverage().is_truncated(),
                dispatch.coverage().is_exhaustive(),
            ),
            observations: Box::new([SourceDispatchObservation {
                call,
                quality,
                dispatch,
                callee_binding: Default::default(),
            }]),
        });
        self.project_source_dispatch(file, outcome)
    }

    /// Project one oracle source-dispatch answer into the row vocabulary,
    /// without re-deriving anything.
    fn project_source_dispatch(
        &mut self,
        file: &ProjectFile,
        mut outcome: SemanticOutcome<crate::analyzer::semantic::SourceDispatchResult>,
    ) -> (super::dispatch::DispatchSiteAnswer, Incompleteness) {
        use super::dispatch::{DispatchArm, DispatchSiteAnswer, DispatchStatus};

        // The dispatch fill has closed and forwarded its reads into this
        // capture. Stamp that capture on every carrier now, so a consumer can
        // tell a same-capture use (already covered) from a cross-capture one.
        if let Some(result) = source_dispatch_available_mut(&mut outcome) {
            let analyzer = self.workspace.analyzer();
            for observation in result.observations_mut() {
                if let Some(binding) = observation.callee_binding.0.as_mut() {
                    binding.mark_published(analyzer);
                }
            }
        }
        let dispatch_cause = source_dispatch_outcome_cause(&outcome);
        let status = DispatchStatus::from_outcome(&outcome);
        let label = status.label();
        let semantic_unsupported = match &outcome {
            SemanticOutcome::Unsupported { capability, .. } => Some(capability.label()),
            _ => None,
        };
        let exceeded_limit = outcome
            .budget_exceeded()
            .map(|exceeded| exceeded.dimension().public_lane().label());
        if let Some(exceeded) = outcome.budget_exceeded() {
            self.budget_exhausted = true;
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                &exceeded.to_string(),
            );
        }
        let Some(result) = outcome.available_value() else {
            return (
                DispatchSiteAnswer::interrupted(
                    DispatchStatus::from_outcome(&outcome),
                    semantic_unsupported,
                    exceeded_limit,
                ),
                Self::partial_outcome_code(&outcome).1,
            );
        };

        let coverage = result.coverage();
        let mut arms = Vec::new();
        let mut call_contexts = Vec::with_capacity(result.observations().len());
        let mut unnamed_boundaries = Vec::new();
        let mut has_unnamed_external_import_boundary = false;
        let mut has_consulted_import_gap = false;
        let mut has_receiver_prefix_bound = false;
        let mut coverage_reasons = Vec::new();
        for observation in result.observations() {
            let call = observation.call();
            let semantic_call = call
                .procedure()
                .semantics()
                .call_site(call.id())
                .expect("source dispatch retains a valid semantic call-site handle");
            let caller_locator = call.procedure().semantics().locator();
            let caller = self.definition_for_locator(caller_locator);
            let caller_is_exact = caller
                .as_ref()
                .is_some_and(|unit| self.locator_exactly_names_unit(caller_locator, unit));
            let call_context = call_contexts.len();
            call_contexts.push(super::dispatch::DispatchCallContext {
                call: Some((call.procedure().durable_key(), call.id())),
                proven_non_callable: observation.dispatch().resolver_proved_no_callee(),
                residuals: observation
                    .dispatch()
                    .boundaries()
                    .iter()
                    .filter(|boundary| boundary.kind.target_locator().is_none())
                    .map(|boundary| boundary.kind.clone())
                    .collect(),
                member_receiver_preparation: observation.dispatch().member_receiver_preparation(),
                procedure_id: procedure_wire_id(call.procedure()),
                caller,
                caller_is_exact,
                unnamed_boundaries: observation
                    .dispatch()
                    .boundaries()
                    .iter()
                    .filter(|boundary| boundary.kind.target_locator().is_none())
                    .map(|boundary| DispatchBoundaryClass::from_kind(&boundary.kind))
                    .collect(),
            });
            for candidate in observation.dispatch().candidates() {
                if !matches!(candidate.proof(), ProofStatus::Proven)
                    || !matches!(candidate.completeness(), EvidenceCompleteness::Complete)
                {
                    coverage_reasons.push(format!(
                        "candidate: proof={:?}, completeness={:?}",
                        candidate.proof(),
                        candidate.completeness()
                    ));
                }
                let target = candidate.target();
                let target_file = super::witness_projection::locator_file(
                    self.workspace,
                    target.semantics().locator(),
                );
                let Some(target) = self.select_procedure(&target_file, target.clone()) else {
                    continue;
                };
                let locator = target.semantics().locator();
                arms.push(DispatchArm {
                    call_context,
                    target_kind: Some(target.semantics().kind()),
                    target_procedure: Some(target.durable_key()),
                    target_locator: Some(locator.clone()),
                    boundary: None,
                    execution_timing: dispatch_arm_execution_timing(
                        semantic_call.execution_timing,
                        None,
                    ),
                    target_id: super::dispatch::target_identity(
                        Some(target.artifact().key().public_fingerprint().to_string()).as_deref(),
                        locator,
                    ),
                    target_path: locator.path().as_str().to_string(),
                    target_unit: self
                        .definition_for_locator(locator)
                        .filter(|unit| self.locator_exactly_names_unit(locator, unit)),
                    external_callee_identity: None,
                    exact_external_target: None,
                    // A dispatch candidate names a materialized procedure, so
                    // it never carries an unmaterialized identity.
                    unmaterialized_target: None,
                    proof: candidate.proof().into(),
                    override_demoted: candidate.override_demoted(),
                    static_member: target.semantics().properties().is_static,
                    completeness: candidate.completeness().into(),
                    boundary_kind: None,
                    boundary_reason: None,
                });
            }
            for boundary in observation.dispatch().boundaries() {
                if boundary.partial_cause == Some(
                    crate::analyzer::semantic::DispatchBoundaryPartialCause::FieldCallableTargetsNotEnumerated,
                ) {
                    coverage_reasons.push("field_callable_targets_not_enumerated".into());
                }
                has_receiver_prefix_bound |= boundary.partial_cause == Some(
                    crate::analyzer::semantic::DispatchBoundaryPartialCause::ReceiverPrefixBound,
                );
                coverage_reasons.push(format!(
                    "{} boundary: proof={:?}, completeness={:?}",
                    boundary.kind.label(),
                    boundary.proof,
                    boundary.completeness
                ));
                // An unresolved or truncated residual arm names no target. It
                // is already reflected in the site's coverage; inventing a row
                // for it would claim a target that does not exist. It is
                // counted, though: a consumer reasoning over the arm set has no
                // other way to learn the set is not the whole answer.
                let Some(locator) = boundary.kind.target_locator() else {
                    if matches!(boundary.kind, DispatchBoundaryKind::External(None))
                        && boundary.from_import_boundary
                        && semantic_call.receiver.is_none()
                        && crate::analyzer::common::language_for_file(file) == Language::Rust
                    {
                        has_unnamed_external_import_boundary = true;
                    }
                    if boundary.partial_cause.is_some_and(crate::analyzer::semantic::DispatchBoundaryPartialCause::has_consulted_import_gap)
                        && crate::analyzer::common::language_for_file(file) == Language::Rust
                    {
                        has_consulted_import_gap = true;
                    }
                    unnamed_boundaries.push(DispatchBoundaryClass::from_kind(&boundary.kind));
                    continue;
                };
                let fingerprint = boundary
                    .exact_external_target()
                    .map(|target| target.artifact().public_fingerprint().to_string());
                arms.push(DispatchArm {
                    call_context,
                    target_kind: None,
                    target_procedure: None,
                    target_locator: Some(locator.clone()),
                    boundary: Some(boundary.kind.clone()),
                    execution_timing: dispatch_arm_execution_timing(
                        semantic_call.execution_timing,
                        Some(&boundary.kind),
                    ),
                    target_id: super::dispatch::target_identity(fingerprint.as_deref(), locator),
                    target_path: locator.path().as_str().to_string(),
                    target_unit: self
                        .definition_for_locator(locator)
                        .filter(|unit| self.locator_exactly_names_unit(locator, unit)),
                    external_callee_identity: boundary.external_callee_identity().cloned(),
                    exact_external_target: boundary.exact_external_target().cloned(),
                    // #1978: a fully-qualified callee the workspace never
                    // materializes still has a canonical member identity. It
                    // is the only way a consumer can key an activated pack
                    // lookup for this arm, so it is retained rather than
                    // dropped with the rest of the boundary.
                    unmaterialized_target: boundary.unmaterialized_external_target().cloned(),
                    proof: (&boundary.proof).into(),
                    override_demoted: false,
                    static_member: false,
                    completeness: (&boundary.completeness).into(),
                    boundary_kind: Some(DispatchBoundaryClass::from_kind(&boundary.kind)),
                    boundary_reason: boundary.partial_cause,
                });
            }
        }
        let residual_proven_external = super::dispatch::residual_is_proven_external(
            result
                .observations()
                .iter()
                .flat_map(|observation| observation.dispatch().boundaries()),
            has_consulted_import_gap,
        );
        let incompleteness =
            dispatch_cause.map_or(Incompleteness::Content, Incompleteness::Operational);
        let call_site_count = result.observations().len();
        // One observation means every reported arm belongs to the call whose
        // callee token the dispatch resolved, so the carrier can answer that
        // one question. Several observations can disagree on the callee; each
        // carrier is then only producer-side evidence whose receipt is already
        // published, so drop it and keep the cold lookup.
        let callee_binding = match source_dispatch_available_mut(&mut outcome) {
            Some(result) if call_site_count == 1 => {
                result.observations_mut()[0].callee_binding.0.take()
            }
            Some(result) => {
                for observation in result.observations_mut() {
                    drop(observation.callee_binding.0.take());
                }
                None
            }
            None => None,
        };
        (
            DispatchSiteAnswer {
                outcome: label,
                status,
                coverage,
                coverage_reasons: aggregate_coverage_reasons(coverage_reasons),
                call_site_count,
                semantic_unsupported,
                exceeded_limit,
                arms,
                call_contexts,
                unnamed_boundaries,
                has_unnamed_external_import_boundary,
                has_consulted_import_gap,
                has_receiver_prefix_bound,
                has_operational_stop: dispatch_cause.is_some(),
                callee_binding,
                residual_proven_external,
            },
            incompleteness,
        )
    }

    /// Project the ordered normal results of the semantic call represented by
    /// one exact structural call shape.
    pub(super) fn call_results_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        site_id: &str,
        site_ast_id: &str,
    ) -> Vec<SemanticCallResultValue> {
        self.call_results_at_source_with_cause(file, range, site_id, site_ast_id)
            .unwrap_or_default()
    }

    pub(super) fn call_results_at_source_with_cause(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        site_id: &str,
        site_ast_id: &str,
    ) -> Result<Vec<SemanticCallResultValue>, Incompleteness> {
        let (artifact, source, quality) =
            self.materialize(file).map_err(ArtifactUnavailable::cause)?;
        let indexes = self.source_call_indexes_for_range(file, &artifact, range)?;
        let mut candidates = indexes
            .iter()
            .flat_map(|index| index.exact_candidates(range))
            .map(|candidate| (false, candidate))
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            candidates.extend(
                indexes
                    .iter()
                    .flat_map(|index| index.candidates.iter())
                    .filter(|candidate| {
                        candidate.span.start <= range.start_byte
                            && candidate.span.end >= range.end_byte
                    })
                    .map(|candidate| (true, candidate)),
            );
        }
        candidates.sort_by(|(left_inexact, left), (right_inexact, right)| {
            (
                left_inexact,
                left.span.len(),
                left.span.start,
                left.procedure.semantics().locator(),
                left.call.id(),
            )
                .cmp(&(
                    right_inexact,
                    right.span.len(),
                    right.span.start,
                    right.procedure.semantics().locator(),
                    right.call.id(),
                ))
        });
        let Some((best_inexact, best)) = candidates.first() else {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                "structural call shape does not identify a semantic call site",
            );
            return Ok(Vec::new());
        };
        let rank = (*best_inexact, best.span.len());
        candidates.retain(|(inexact, candidate)| (*inexact, candidate.span.len()) == rank);
        let first_span = candidates[0].1.span.clone();
        let first_procedure = candidates[0].1.procedure.semantics().locator().clone();
        if candidates.iter().any(|(_, candidate)| {
            candidate.span != first_span
                || candidate.procedure.semantics().locator() != &first_procedure
        }) {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                "structural call shape identifies multiple distinct semantic source calls",
            );
            return Ok(Vec::new());
        }

        let unique_source_call = candidates.len() == 1;
        let results = candidates
            .into_iter()
            .flat_map(|(inexact, candidate)| {
                let call = candidate
                    .procedure
                    .semantics()
                    .call_site(candidate.call.id())
                    .expect("validated semantic call handle resolves");
                call.normal_result_values()
                    .enumerate()
                    .map(|(ordinal, value)| SemanticCallResultValue {
                        handle: candidate.call.clone(),
                        ordinal,
                        value,
                        site_id: site_id.to_owned(),
                        site_ast_id: site_ast_id.to_owned(),
                        source_mapping_exact: !inexact
                            && unique_source_call
                            && candidate
                                .procedure
                                .semantics()
                                .source_mapping(call.source)
                                .is_some_and(|mapping| {
                                    mapping.kind
                                        == crate::analyzer::semantic::SourceMappingKind::Exact
                                }),
                        file: file.clone(),
                        source: source.clone(),
                        quality: quality.clone(),
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        Ok(results)
    }

    /// The logical actual count already recorded by the file producer. This
    /// lookup neither infers a result arity nor materializes result slots.
    pub(super) fn call_argument_count_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
    ) -> Option<usize> {
        let (artifact, _, _) = self.materialize(file).ok()?;
        let indexes = self
            .source_call_indexes_for_range(file, &artifact, range)
            .ok()?;
        let candidate = unique_exact_source_call_candidate(&indexes, range)?;
        Some(
            candidate
                .procedure
                .semantics()
                .call_site(candidate.call.id())?
                .arguments
                .len(),
        )
    }

    /// Correlate an exact source call occurrence with its semantic invoke
    /// point. Ambiguous or non-exact mappings stay absent for the caller to
    /// report as open evidence.
    pub(super) fn call_site_identity_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
    ) -> Option<(String, String)> {
        let (artifact, _, _) = self.materialize(file).ok()?;
        let indexes = self
            .source_call_indexes_for_range(file, &artifact, range)
            .ok()?;
        let Some(candidate) = unique_exact_source_call_candidate(&indexes, range) else {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                "structural call site has no unique exact semantic call-point mapping",
            );
            return None;
        };
        let call = candidate
            .procedure
            .semantics()
            .call_site(candidate.call.id())?;
        let point = candidate.procedure.point_handle(call.point)?;
        debug_assert_eq!(
            point.procedure().artifact().key().path().as_path(),
            file.rel_path(),
            "CallBinding.program_point_id must belong to its row file"
        );
        Some((
            call_site_wire_id(&candidate.call),
            program_point_wire_id(&point),
        ))
    }

    /// Retain the request's pinned active-model snapshot for bounded questions.
    pub(super) fn lock_active_models(
        &self,
    ) -> Option<Arc<crate::analyzer::store::active_models::ResolvedActiveSemanticModels>> {
        self.semantic_model_input
            .snapshot()
            .map(|snapshot| Arc::clone(snapshot.active_models()))
    }

    /// Absence is proven only for a deliberate model-free input or a
    /// completed activation that selected no models.
    pub(super) fn lock_models_proven_absent(&self) -> bool {
        self.semantic_model_input
            .activation_read()
            .is_none_or(|read| {
                matches!(
                    read.status(),
                    crate::analyzer::semantic_model::SemanticModelOverlayStatus::NoModels
                )
            })
    }

    /// Ask the active model matcher for a single resolved member shape.
    pub(super) fn lock_member_summary(
        &self,
        language: &str,
        owner: &str,
        member: &str,
        has_receiver: bool,
        arity: u32,
    ) -> Option<crate::analyzer::store::active_models::ProcedureSummaryMatch> {
        let active = self.semantic_model_input.snapshot()?.active_models();
        Some(
            active.procedure_summaries_for_member(ProcedureSummaryMemberKey::new(
                language,
                owner,
                member,
                has_receiver,
                arity,
            )),
        )
    }

    /// Ask the active model matcher for one resolved external target, which
    /// applies the target's own member applicability, selected Python
    /// distribution artifact and actual-to-formal slots. Shape-only discovery
    /// must not stand in for this question.
    pub(super) fn lock_external_target_summary(
        &self,
        target: &crate::analyzer::semantic::UnmaterializedExternalTarget,
    ) -> Option<crate::analyzer::store::active_models::ProcedureSummaryMatch> {
        let active = self.semantic_model_input.snapshot()?.active_models();
        Some(active.procedure_summaries_for_external_target(target))
    }

    /// Request Rust-owned non-self exclusions under this query's budget.
    pub(super) fn recursion_call_exclusions(
        &mut self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        procedure: &SemanticProcedureValue,
        reserve_certificates: &mut dyn FnMut(usize) -> bool,
        admit_work: &mut dyn FnMut(usize) -> bool,
    ) -> Result<Option<crate::analyzer::languages::RecursionCallExclusions>, DerivationExecutionCause>
    {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        if cancellation.is_cancelled() || cancellation.soft_deadline_passed() {
            return Err(DerivationExecutionCause::Cancelled);
        }
        let refusals = self.budget.refusal_count();
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        let result = support.self_recursion_call_exclusions(
            self.workspace.analyzer(),
            prepared,
            procedure.source_text(),
            &procedure.handle,
            reserve_certificates,
            admit_work,
            &mut request,
        );
        if cancellation.is_cancelled() || cancellation.soft_deadline_passed() {
            return Err(DerivationExecutionCause::Cancelled);
        }
        if self.budget.refusal_count() != refusals {
            self.budget_exhausted = true;
            return Err(DerivationExecutionCause::Budget);
        }
        Ok(result.ok().flatten())
    }

    /// Request language-owned syntax certificates under this query's budget.
    pub(super) fn recursion_syntax(
        &mut self,
        support: &dyn crate::analyzer::languages::LanguageSupport,
        prepared: &brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree,
        procedure: &SemanticProcedureValue,
        calls: &[crate::analyzer::semantic::CallSiteId],
        reserve_certificates: &mut dyn FnMut(usize) -> bool,
        admit_work: &mut dyn FnMut(usize) -> bool,
    ) -> Result<Option<crate::analyzer::languages::RecursionSyntaxFacts>, DerivationExecutionCause>
    {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        if cancellation.is_cancelled() || cancellation.soft_deadline_passed() {
            return Err(DerivationExecutionCause::Cancelled);
        }
        let refusals = self.budget.refusal_count();
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        let result = support.self_recursion_syntax(
            self.workspace.analyzer(),
            prepared,
            procedure.source_text(),
            &procedure.handle,
            calls,
            reserve_certificates,
            admit_work,
            &mut request,
        );
        if cancellation.is_cancelled() || cancellation.soft_deadline_passed() {
            return Err(DerivationExecutionCause::Cancelled);
        }
        if self.budget.refusal_count() != refusals {
            self.budget_exhausted = true;
            return Err(DerivationExecutionCause::Budget);
        }
        Ok(result.ok().flatten())
    }

    /// Select the procedure owning a structural call. The
    /// source-call index and selected procedure both belong to this request's
    /// artifact; a changed or ambiguous occurrence is incomplete.
    pub(super) fn selected_source_call(
        &mut self,
        site: &super::CallSiteValue,
        consumer: &str,
    ) -> Option<(
        SemanticProcedureValue,
        crate::analyzer::semantic::CallSiteId,
    )> {
        let file = &site.0.file;
        let (artifact, source, quality) = self.materialize(file).ok()?;
        let indexes = self
            .source_call_indexes_for_range(file, &artifact, site.0.range)
            .ok()?;
        let Some(candidate) = unique_exact_source_call_candidate(&indexes, site.0.range) else {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                &format!("{consumer} has no unique exact semantic call mapping"),
            );
            return None;
        };
        if site
            .4
            .as_ref()
            .is_some_and(|id| id != &call_site_wire_id(&candidate.call))
        {
            self.push_source_generation_changed(file);
            return None;
        }
        let call_handle = candidate.call.clone();
        let selected = self.select_procedure(file, candidate.procedure)?;
        if selected.exact_identity() != call_handle.procedure().exact_identity() {
            self.push_source_generation_changed(file);
            return None;
        }
        let Some(call_id) = self.lock_call_ordinal(&selected, &call_handle, site.0.range) else {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                &format!("{consumer} selected procedure has no exact call mapping"),
            );
            return None;
        };
        Some((
            SemanticProcedureValue {
                handle: selected,
                file: file.clone(),
                source,
                quality,
            },
            call_id,
        ))
    }

    /// Project an indexed call ordinal only inside its exact materialization.
    /// The source index already proved uniqueness; this performs one dense
    /// lookup and verifies its exact source range without scanning the body.
    pub(super) fn lock_call_ordinal(
        &self,
        procedure: &ProcedureHandle,
        indexed: &CallSiteHandle,
        range: crate::analyzer::Range,
    ) -> Option<crate::analyzer::semantic::CallSiteId> {
        if procedure.exact_identity() != indexed.procedure().exact_identity() {
            return None;
        }
        #[cfg(test)]
        self.lock_memo.note_call_ordinal_lookup();
        let call = procedure.semantics().call_site(indexed.id())?;
        let mapping = procedure.semantics().source_mapping(call.source)?;
        let span = mapping.locator.anchor().span();
        (mapping.kind == SourceMappingKind::Exact
            && span.start_byte() as usize == range.start_byte
            && span.end_byte() as usize == range.end_byte)
            .then_some(call.id)
    }

    /// One exact structural call in a complete semantic source snapshot.
    pub(super) fn exact_call_site_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        source_identity: ContentIdentity,
    ) -> Option<(
        CallSiteHandle,
        Vec<crate::analyzer::semantic::service::CandidateMacroRefusalEvidence>,
    )> {
        let (artifact, _, quality) = self.materialize(file).ok()?;
        if source_identity != artifact.key().revision().content() {
            self.push_source_generation_changed(file);
            return None;
        }
        if !quality.is_complete() {
            return None;
        }
        let indexes = self
            .source_call_indexes_for_range(file, &artifact, range)
            .ok()?;
        let call = unique_exact_source_call_candidate(&indexes, range)?.call;
        let selected = self
            .select_procedure_with_evidence(file, call.procedure().clone())
            .ok()?;
        Some((call, selected.refusals))
    }

    /// Whether the selected procedure realizes the candidate invocation at this
    /// source range as an intrinsic (#11251). An intrinsic is not a call, so its
    /// call-shape row is dropped. A refused or unproven candidate is not one: it
    /// keeps its candidate row and its refusal reason.
    pub(super) fn admitted_intrinsic_at_source(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        source_identity: ContentIdentity,
    ) -> bool {
        let Ok((artifact, _, quality)) = self.materialize(file) else {
            return false;
        };
        if source_identity != artifact.key().revision().content() {
            self.push_source_generation_changed(file);
            return false;
        }
        if !quality.is_complete() {
            return false;
        }
        // A candidate macro invocation is lowered in the innermost procedure
        // whose source span contains it, directly or nested in another
        // candidate macro (log::info!("{}", matches!(x, 1))). The candidate
        // records live on that procedure's selected alternate, so only it is
        // selected. A file-wide query therefore makes one procedure pass and
        // one selection per candidate, and an unrelated procedure's selection
        // cannot refuse it.
        let contains = |procedure: &&ProcedureSemantics| {
            let span = procedure.locator().anchor().span();
            span.start_byte() as usize <= range.start_byte
                && range.end_byte <= span.end_byte() as usize
        };
        let Some(owner) = artifact
            .procedures()
            .iter()
            .filter(contains)
            .min_by_key(|procedure| {
                let span = procedure.locator().anchor().span();
                span.end_byte() - span.start_byte()
            })
        else {
            return false;
        };
        let base = artifact
            .procedure_handle(owner.id())
            .expect("indexed procedure exists");
        let Some(selected) = self.select_procedure(file, base) else {
            return false;
        };
        matches!(
            crate::analyzer::usages::call_shape::admitted_candidate_realization(&selected, range),
            crate::analyzer::usages::call_shape::AdmittedCandidateRealization::Intrinsic
        )
    }

    /// Charge the query's shared traversal ledger for each inspected source
    /// node. A receipt execution's narrower traversal cap is checked without
    /// mutating its child: into_receipt applies the accumulated delta once.
    pub(super) fn source_callable_scope_step(
        &mut self,
        file: &ProjectFile,
    ) -> Result<(), crate::analyzer::usages::call_relations::SourceCallableStop> {
        use crate::analyzer::usages::call_relations::SourceCallableStop;
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::Cancelled,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                "source callable traversal was cancelled",
            );
            return Err(SourceCallableStop::Cancelled);
        }
        if let Some((_, execution)) = &self.receipt_execution {
            let (_, probe) = execution.fork();
            if !probe.charge_traversal(self.traversal_steps.saturating_add(1)) {
                self.exhaust_traversal_budget(file, "source callable traversal");
                return Err(SourceCallableStop::ExceededBudget);
            }
        }
        if !self.charge_consumer_traversal(file, 1, "source callable traversal") {
            return Err(
                if self
                    .cancellation
                    .is_some_and(CancellationToken::is_cancelled)
                {
                    SourceCallableStop::Cancelled
                } else {
                    SourceCallableStop::ExceededBudget
                },
            );
        }
        Ok(())
    }

    fn source_callable_outcome<T>(
        &mut self,
        file: &ProjectFile,
        outcome: Result<SemanticOutcome<T>, crate::analyzer::semantic::SemanticProviderError>,
    ) -> crate::analyzer::usages::call_relations::SourceCallableResult<T> {
        use crate::analyzer::usages::call_relations::{SourceCallableResult, SourceCallableStop};
        match outcome {
            Ok(SemanticOutcome::Complete { value, .. }) => SourceCallableResult::Found(value),
            Ok(SemanticOutcome::Cancelled { .. }) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::Cancelled,
                    Incompleteness::Operational(DerivationExecutionCause::Cancelled),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    "selected source callable application was cancelled",
                );
                SourceCallableResult::Stopped(SourceCallableStop::Cancelled)
            }
            Ok(SemanticOutcome::ExceededBudget { .. }) => {
                self.budget_exhausted = true;
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    Incompleteness::Operational(DerivationExecutionCause::Budget),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    "selected source callable application exceeded its semantic budget",
                );
                SourceCallableResult::Stopped(SourceCallableStop::ExceededBudget)
            }
            Ok(outcome) => {
                self.push_diagnostic_with_cause(
                    Self::partial_outcome_code(&outcome),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    "selected source callable application did not complete",
                );
                SourceCallableResult::Unavailable
            }
            Err(crate::analyzer::semantic::SemanticProviderError::Memory(exceeded)) => {
                self.budget_exhausted = true;
                self.push_lease_refusal(file, SemanticArtifactLeaseError::Memory(exceeded));
                SourceCallableResult::Stopped(SourceCallableStop::ExceededBudget)
            }
            Err(error) => {
                self.workspace.analyzer().record_unattributed_read();
                let refusal = ArtifactUnavailable::from_provider_error(&error);
                self.push_diagnostic(
                    refusal.code,
                    refusal.cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &error.to_string(),
                );
                if refusal == ArtifactUnavailable::BUDGET {
                    SourceCallableResult::Stopped(SourceCallableStop::ExceededBudget)
                } else {
                    SourceCallableResult::Unavailable
                }
            }
        }
    }

    /// The selected oracle's complete argument and receiver application for
    /// one source-local JS callable. Complete/exhaustive CallBindings validates
    /// that every declared receiver is bound; refusing receiver relations here
    /// limits this reader to calls with no dynamic-this adaptation. This
    /// certificate is candidate and call specific, never a layout memo.
    pub(super) fn selected_source_callable_argument_ordinals(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        call: &CallSiteHandle,
        target_key: &brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
        target_locator: &SemanticLocator,
        actual_count: usize,
    ) -> crate::analyzer::usages::call_relations::SourceCallableResult<Vec<usize>> {
        use crate::analyzer::usages::call_relations::{SourceCallableResult, SourceCallableStop};
        // Dispatch pipeline values retain only durable identities. Resolve the
        // exact call again through the same bounded prepared source session;
        // candidate/artifact handles live only for this application operation.
        let outcome = match self.prepared_dispatch_at_source(file, range, false) {
            Some(outcome) => outcome,
            None => {
                let Ok(materialized) = self.materialized_outcome(file) else {
                    return SourceCallableResult::Unavailable;
                };
                self.begin_prepared_dispatch_at_source(file, materialized, range, false)
            }
        };
        let dispatch = match self.source_callable_outcome(file, outcome) {
            SourceCallableResult::Found(value) => value,
            SourceCallableResult::Unavailable => return SourceCallableResult::Unavailable,
            SourceCallableResult::Stopped(reason) => return SourceCallableResult::Stopped(reason),
        };
        if !self.artifact_window_fits(file) {
            self.budget_exhausted = true;
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                "selected source callable application exceeded its artifact window",
            );
            return SourceCallableResult::Stopped(SourceCallableStop::ExceededBudget);
        }
        let [observation] = dispatch.observations() else {
            return SourceCallableResult::Unavailable;
        };
        let fresh_call = observation.call();
        if fresh_call.procedure().durable_key() != call.procedure().durable_key()
            || fresh_call.id() != call.id()
            || !dispatch.coverage().is_exhaustive()
            || !observation.dispatch().coverage().is_exhaustive()
            || !observation.dispatch().boundaries().is_empty()
            || observation.dispatch().resolver_proved_no_callee()
        {
            return SourceCallableResult::Unavailable;
        }
        let [candidate] = observation.dispatch().candidates() else {
            return SourceCallableResult::Unavailable;
        };
        let Some(call_row) = fresh_call
            .procedure()
            .semantics()
            .call_site(fresh_call.id())
        else {
            return SourceCallableResult::Unavailable;
        };
        if candidate.target().durable_key() != *target_key
            || candidate.target().semantics().locator() != target_locator
            || candidate.proof().label() != "proven"
            || candidate.completeness().label() != "complete"
            || candidate.target().semantics().properties().call_boundary
                != crate::analyzer::semantic::ProcedureCallBoundary::Direct
            || call_row.arguments.len() != actual_count
            || call_row.receiver.is_some()
        {
            return SourceCallableResult::Unavailable;
        }
        let oracle = crate::analyzer::semantic::WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            self.workspace,
            self.semantic_model_input.clone(),
            DispatchHints::empty(),
        );
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &collector {
            request = request.with_artifact_collector(collector);
        }
        let outcome = oracle.call_bindings(
            fresh_call,
            candidate,
            &OracleCallContext::empty(),
            &mut request,
        );
        drop(request);
        let bindings = match self.source_callable_outcome(file, outcome) {
            SourceCallableResult::Found(value) => value,
            SourceCallableResult::Unavailable => return SourceCallableResult::Unavailable,
            SourceCallableResult::Stopped(reason) => return SourceCallableResult::Stopped(reason),
        };
        if !bindings.coverage().is_exhaustive() {
            return SourceCallableResult::Unavailable;
        }
        let mut ordinals = vec![None; actual_count];
        for binding in bindings.bindings() {
            let CallBinding::ArgumentGroup(group) = binding else {
                // A receiver relation means this application needs a dynamic
                // receiver. The initial local reader admits only the oracle's
                // complete no-receiver application contract.
                if matches!(binding, CallBinding::Receiver { .. }) {
                    return SourceCallableResult::Unavailable;
                }
                continue;
            };
            if !group.coverage().is_exhaustive() {
                return SourceCallableResult::Unavailable;
            }
            for mapping in group.mappings() {
                if !matches!(mapping.proof(), ProofStatus::Proven)
                    || !matches!(mapping.completeness(), EvidenceCompleteness::Complete)
                {
                    return SourceCallableResult::Unavailable;
                }
                let ProcedurePortKind::Parameter { ordinal } = mapping.value().formal().kind()
                else {
                    return SourceCallableResult::Unavailable;
                };
                let position = mapping.value().source_index() as usize;
                let Some(slot) = ordinals.get_mut(position) else {
                    return SourceCallableResult::Unavailable;
                };
                if slot.replace(ordinal as usize).is_some() {
                    return SourceCallableResult::Unavailable;
                }
            }
        }
        ordinals.into_iter().collect::<Option<Vec<_>>>().map_or(
            SourceCallableResult::Unavailable,
            SourceCallableResult::Found,
        )
    }

    /// The exact artifact outcome already retained for this file.
    ///
    /// Flow-state consumers that join back to the handles projected above
    /// must derive from this allocation, not independently materialize an
    /// artifact with the same durable key. Handle identity intentionally
    /// distinguishes those allocations when a complete artifact was evicted
    /// or the provider returned a partial outcome.
    ///
    /// The first request for a file materializes once and forwards the
    /// producer's typed failure immediately, even when a source failure left
    /// an available outcome in the cache. A later request is a cache hit: it
    /// returns the native outcome whenever it holds an artifact, whatever its
    /// source or its Cancelled/partial verdict, without re-materializing or
    /// re-admitting its input. That first-miss/later-hit asymmetry is inherited
    /// from the previous Option contract and tracked separately in #14170.
    /// Either way the producer or the hit has attached the diagnostic for the
    /// outcome's actual cause before this returns.
    pub(super) fn materialized_outcome(
        &mut self,
        file: &ProjectFile,
    ) -> Result<SemanticOutcome<Arc<SemanticArtifact>>, ArtifactUnavailable> {
        let hit = self.cache.contains_key(file);
        if !hit {
            self.materialize(file)?;
        }
        let cached = self
            .cached_materialization(file)
            .cloned()
            .expect("a successful materialization is cached");
        match cached {
            CachedSemanticMaterialization::Outcome { outcome, .. } => {
                if hit {
                    if let Some(artifact) = outcome.available_value() {
                        self.budget.observe_consumed_artifact(artifact);
                    }
                    self.publish_outcome_diagnostics(file, &outcome, false);
                }
                if outcome.available_value().is_some() {
                    Ok(outcome)
                } else {
                    Err(ArtifactUnavailable::of_outcome(&outcome))
                }
            }
            refused => {
                assert!(hit, "a successful materialization caches an outcome");
                Err(self.publish_cached_refusal(file, &refused))
            }
        }
    }

    #[cfg(test)]
    pub(super) fn replace_materialized_outcome_for_test(
        &mut self,
        file: &ProjectFile,
        replacement: SemanticOutcome<Arc<SemanticArtifact>>,
    ) {
        let CachedSemanticMaterialization::Outcome { outcome, .. } = self
            .cache
            .get_mut(file)
            .map(|record| &mut record.value)
            .expect("test file was materialized")
        else {
            panic!("test file did not materialize");
        };
        *outcome = replacement;
    }

    /// Run `run` over the file's artifact, materialized at most once per query
    /// and charged to the query's semantic budget, with a request that spends
    /// that same budget under the query's cancellation. The workspace and the
    /// query's activation snapshot are passed along for the language rules that
    /// build their own oracle. An exhausted budget or an unavailable artifact is
    /// an error, and the budget diagnostic has already been recorded.
    pub(super) fn with_cached_artifact<R>(
        &mut self,
        file: &ProjectFile,
        run: impl FnOnce(
            &'a WorkspaceAnalyzer,
            SemanticModelInput,
            &Arc<SemanticArtifact>,
            &mut SemanticRequest<'_>,
        ) -> R,
    ) -> Result<R, ArtifactUnavailable> {
        let outcome = self.materialized_outcome(file)?;
        let artifact = outcome
            .available_value()
            .expect("a materialized outcome holds an artifact");
        let workspace = self.workspace;
        let snapshot = self.semantic_model_input.clone();
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        // Artifacts the callback materializes join the query's lease window
        // like every other read of this context.
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        Ok(run(workspace, snapshot, artifact, &mut request))
    }

    /// Admit one language-rule proof before publishing its positive row role.
    /// Exact artifacts and proof heaps join the same existing lease authority;
    /// neither a partial materialization nor its diagnostics are upgraded.
    pub(super) fn retain_selected_pattern_source(
        &mut self,
        file: &ProjectFile,
        proof: &Arc<SelectedPatternObservation>,
    ) -> bool {
        let Some(heap) = self.selected_pattern_heap.as_mut() else {
            return false;
        };
        let before = heap.bytes();
        heap.arc(proof, |proof, heap| proof.retained_heap(heap));
        let owned_bytes = heap
            .bytes()
            .checked_sub(before)
            .expect("owner census is monotonic");
        let artifact = proof.observation().point().procedure().artifact();
        // A cached partial artifact was charged as active, unleased memory.
        // Transfer that charge to its exact lease rather than counting twice.
        let active_bytes = self.active_retained_bytes;
        let window = self
            .artifact_window
            .take()
            .unwrap_or_else(|| self.artifact_leases.begin_precharged_window(active_bytes));
        let retained = window.retain_exact_owner(file, artifact, proof, owned_bytes);
        let result = match retained {
            Ok(()) => window.commit(&mut self.artifact_leases),
            Err(error) => {
                window.discard();
                Err(error)
            }
        };
        if let Err(error) = result {
            self.selected_pattern_heap = None;
            self.budget_exhausted = true;
            self.push_lease_refusal(file, error);
            return false;
        }
        self.active_retained_bytes = active_bytes;
        self.observe_transient_active_retained_bytes(0);
        proof.replay_reads(self.workspace);
        true
    }

    /// How many uncached semantic materialization attempts this query has made.
    #[cfg(test)]
    pub(super) fn materialization_attempts(&self) -> usize {
        self.attempts
    }

    fn source_call_indexes_for_range(
        &mut self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        range: crate::analyzer::Range,
    ) -> Result<Vec<Arc<SemanticSourceCallIndex>>, Incompleteness> {
        let include_candidate_macro_owners =
            crate::analyzer::languages::language_support(artifact.key().language().language())
                .is_some_and(|support| support.publishes_candidate_macro_alternates());
        let candidates = if artifact.has_unavailable_slots() {
            enum ScanStop {
                Cancelled,
                AlreadyStopped(DerivationExecutionCause),
                Budget,
            }
            match artifact.source_call_candidates_bounded(
                range,
                include_candidate_macro_owners,
                || {
                    if self.budget_exhausted {
                        return Err(ScanStop::AlreadyStopped(DerivationExecutionCause::Budget));
                    }
                    if self.cancellation().is_cancelled() {
                        return Err(ScanStop::Cancelled);
                    }
                    if let Some((_, execution)) = &self.receipt_execution {
                        let (_, probe) = execution.fork();
                        if !probe.charge_traversal(self.traversal_steps.saturating_add(1)) {
                            return Err(ScanStop::Budget);
                        }
                    }
                    self.charge_consumer_traversal_cause(file, 1, "source call owner selection")
                        .map_err(ScanStop::AlreadyStopped)?;
                    self.budget.charge_work(SemanticWork {
                        nested_entries: 1,
                        ..SemanticWork::default()
                    });
                    Ok(())
                },
            ) {
                Ok(candidates) => candidates,
                Err(ScanStop::Cancelled) => {
                    self.report_source_call_index_cancellation(file);
                    return Err(ArtifactUnavailable::CANCELLED.cause());
                }
                Err(ScanStop::AlreadyStopped(cause)) => {
                    return Err(Incompleteness::Operational(cause));
                }
                Err(ScanStop::Budget) => {
                    if !self.budget_exhausted {
                        self.exhaust_traversal_budget(file, "source call owner selection");
                    }
                    return Err(ArtifactUnavailable::BUDGET.cause());
                }
            }
        } else {
            artifact.source_call_candidates(range, include_candidate_macro_owners)
        };
        let mut unavailable = false;
        for (header, cause) in candidates.unavailable() {
            if self.cancellation().is_cancelled() {
                self.report_source_call_index_cancellation(file);
                return Err(ArtifactUnavailable::CANCELLED.cause());
            }
            let detail = cause.source_call_evidence_gap(header);
            self.analyzer().record_query_incomplete(
                crate::analyzer::QueryReadIncomplete::SemanticEvidenceGap(detail.clone().into()),
            );
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                &detail,
            );
            unavailable = true;
        }
        if unavailable {
            if self.cancellation().is_cancelled() {
                self.report_source_call_index_cancellation(file);
                return Err(ArtifactUnavailable::CANCELLED.cause());
            }
            return Err(Incompleteness::Content);
        }
        candidates
            .procedures()
            .iter()
            .map(|&id| self.procedure_source_call_index(file, artifact, id))
            .collect()
    }

    /// Replay the procedure's selection receipt even when its index is cached.
    fn procedure_source_call_index(
        &mut self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        id: ProcedureId,
    ) -> Result<Arc<SemanticSourceCallIndex>, Incompleteness> {
        let base = artifact
            .procedure_handle(id)
            .expect("indexed procedure exists");
        let procedure_handle = self.select_procedure_with_evidence(file, base)?.handle;
        let key = (file.clone(), id);
        if let Some(cached) = self
            .source_call_indexes
            .read(&memo_attribution(self.workspace.analyzer()), |indexes| {
                indexes.get(&key).cloned()
            })
        {
            if cached.is_none() {
                self.report_source_call_index_cancellation(file);
            }
            return cached.ok_or(ArtifactUnavailable::CANCELLED.cause());
        }
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.report_source_call_index_cancellation(file);
            return Err(ArtifactUnavailable::CANCELLED.cause());
        }
        let procedure = procedure_handle.semantics();
        let call_count = procedure.call_sites().len();
        if call_count == 0 {
            return Ok(Arc::new(SemanticSourceCallIndex::default()));
        }
        let reservation_bytes = match SemanticSourceCallIndex::reservation_bytes(call_count) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.reject_retained_bytes_error(file, error);
                return Err(ArtifactUnavailable::BUDGET.cause());
            }
        };
        let live_reservation = if self.artifact_window.is_some() {
            if reservation_bytes
                > self
                    .limits
                    .max_retained_bytes
                    .saturating_sub(self.physical_retained_bytes())
            {
                // Index metadata is mandatory; discard optional dispatch state
                // when combined physical headroom does not fit both.
                self.evict_prepared_source_dispatch();
            }
            let reservation = match self
                .artifact_window
                .as_ref()
                .expect("the artifact window remains active")
                .try_reserve_precharged_other_live_bytes(reservation_bytes)
            {
                Ok(reservation) => reservation,
                Err(_) => {
                    // Index metadata is mandatory; discard optional dispatch
                    // state only when it blocks this reservation.
                    self.evict_prepared_source_dispatch();
                    match self
                        .artifact_window
                        .as_ref()
                        .expect("the artifact window remains active")
                        .reserve_precharged_other_live_bytes(reservation_bytes)
                    {
                        Ok(reservation) => reservation,
                        Err(_) => {
                            let artifact_window_fits = self.artifact_window_fits(file);
                            assert!(
                                !artifact_window_fits,
                                "a refused index reservation latches its lease-window error"
                            );
                            return Err(ArtifactUnavailable::BUDGET.cause());
                        }
                    }
                }
            };
            if reservation_bytes
                > self
                    .limits
                    .max_retained_bytes
                    .saturating_sub(self.physical_retained_bytes())
            {
                drop(reservation);
                assert!(
                    !self.active_retained_bytes_fit(file, reservation_bytes),
                    "combined physical bytes exceeded max_retained_bytes without dispatch cache"
                );
                return Err(ArtifactUnavailable::BUDGET.cause());
            }
            Some(reservation)
        } else {
            None
        };
        if !self.active_retained_bytes_fit(file, reservation_bytes) {
            return Err(ArtifactUnavailable::BUDGET.cause());
        }
        let mut candidates = Vec::with_capacity(call_count);
        let candidate_storage_bytes =
            SemanticSourceCallIndex::candidate_storage_retained_bytes(call_count)
                .expect("a successful total reservation includes candidate storage");
        self.observe_transient_active_retained_bytes(candidate_storage_bytes);
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.report_source_call_index_cancellation(file);
            drop(candidates);
            if let Err(error) =
                self.retain_source_call_index_entry(key, None, live_reservation, reservation_bytes)
            {
                self.reject_retained_bytes_error(file, error);
            }
            return Err(ArtifactUnavailable::CANCELLED.cause());
        }
        self.traversal_steps = self.traversal_steps.saturating_add(1);
        for call in procedure.call_sites() {
            self.traversal_steps = self.traversal_steps.saturating_add(1);

            let mapping = procedure
                .source_mapping(call.source)
                .expect("validated semantic call has a source mapping");
            candidates.push(SemanticSourceCallCandidate {
                span: byte_span(mapping),
                procedure: procedure_handle.clone(),
                call: procedure_handle
                    .call_site_handle(call.id)
                    .expect("validated semantic call has a scoped handle"),
            });
        }
        assert_eq!(
            candidates.len(),
            call_count,
            "complete artifact call census matches its source-call index"
        );
        candidates.sort_unstable_by_key(|candidate| {
            (
                candidate.span.start,
                candidate.span.end,
                candidate.call.id(),
            )
        });
        let index = SemanticSourceCallIndex {
            candidates: candidates.into_boxed_slice(),
        };
        if let Err(error) = self.retain_source_call_index_entry(
            key.clone(),
            Some(index),
            live_reservation,
            reservation_bytes,
        ) {
            self.reject_retained_bytes_error(file, error);
            return Err(ArtifactUnavailable::BUDGET.cause());
        }
        Ok(self
            .source_call_indexes
            .read(&memo_attribution(self.workspace.analyzer()), |indexes| {
                indexes.get(&key).cloned().flatten()
            })
            .expect("the populated source-call index was just retained"))
    }

    fn report_source_call_index_cancellation(&mut self, file: &ProjectFile) {
        self.push_diagnostic(
            CodeQueryDiagnosticCode::Cancelled,
            Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            "semantic call-result lookup was cancelled",
        );
    }

    fn retain_source_call_index_entry(
        &mut self,
        key: SemanticSourceCallIndexKey,
        index: Option<SemanticSourceCallIndex>,
        live_reservation: Option<SemanticArtifactLeaseLiveReservation>,
        reservation_bytes: usize,
    ) -> Result<(), SemanticArtifactLeaseError> {
        let retained_bytes = match &index {
            Some(index) => index.retained_bytes()?,
            None => SemanticSourceCallIndex::outer_entry_retained_bytes(),
        };
        let file = key.0.clone();
        assert!(
            retained_bytes <= reservation_bytes,
            "semantic source-call index exceeded its pre-allocation reservation"
        );
        assert!(
            self.source_call_indexes
                .read_mut(&memo_attribution(self.workspace.analyzer()), |indexes| {
                    indexes.insert(key, index.map(Arc::new)).is_none()
                }),
            "one semantic source-call index is retained per procedure"
        );
        if let Some(reservation) = live_reservation {
            reservation.retain_exact(retained_bytes);
            self.record_active_retained_bytes(retained_bytes);
        } else {
            assert!(
                self.admit_active_retained_bytes(&file, retained_bytes),
                "a source-call index cannot exceed its successful upper preflight"
            );
        }
        Ok(())
    }

    /// The typed reason [`Self::materialize`] refused, so a mandatory row can
    /// state it instead of reporting a bare unknown.
    fn materialization_gate(
        &self,
        file: &ProjectFile,
    ) -> (super::dispatch::DispatchStatus, Option<&'static str>) {
        match self.cached_materialization(file) {
            Some(CachedSemanticMaterialization::FileBudgetExhausted)
            | Some(CachedSemanticMaterialization::RetainedBudgetExhausted) => {
                (super::dispatch::DispatchStatus::ExceededBudget, None)
            }
            Some(CachedSemanticMaterialization::Outcome { outcome, .. }) => match outcome {
                SemanticOutcome::Cancelled { .. } => {
                    (super::dispatch::DispatchStatus::Cancelled, None)
                }
                SemanticOutcome::Unsupported { capability, .. } => (
                    super::dispatch::DispatchStatus::Unsupported,
                    Some(capability.label()),
                ),
                SemanticOutcome::ExceededBudget { .. } => {
                    (super::dispatch::DispatchStatus::ExceededBudget, None)
                }
                _ => (super::dispatch::DispatchStatus::Unknown, None),
            },
            Some(CachedSemanticMaterialization::OperationalRefusal(refusal, _))
                if *refusal == ArtifactUnavailable::BUDGET =>
            {
                (super::dispatch::DispatchStatus::ExceededBudget, None)
            }
            Some(CachedSemanticMaterialization::OperationalRefusal(..)) | None => {
                (super::dispatch::DispatchStatus::Unknown, None)
            }
        }
    }

    /// The workspace declaration for one semantic procedure locator, or `None`
    /// when the workspace no longer indexes a callable declaration that the
    /// locator's own span aligns with.
    ///
    /// The lookup is span-structural, never name-based: an exactly aligned
    /// declaration wins, and otherwise the smallest declaration whose own
    /// range contains the procedure's anchor span does.
    ///
    /// A locator outside this workspace's mount, such as the synthetic
    /// provenance of an unmaterialized external target, names no workspace
    /// file. Reading its path from disk would fail and report a store failure
    /// for a file that was never part of the workspace.
    fn definition_for_locator(
        &self,
        locator: &SemanticLocator,
    ) -> Option<crate::analyzer::CodeUnit> {
        if locator.mount()
            != WorkspaceMountId::from_root(self.workspace.analyzer().project().root())
        {
            return None;
        }
        let file = super::witness_projection::locator_file(self.workspace, locator);
        super::dispatch::declaration_at_locator(self.workspace.analyzer(), locator, &file)
    }

    /// Whether a semantic procedure locator names this declaration itself,
    /// rather than only a nested callable structurally contained by it.
    ///
    /// Exact source ranges are sufficient. Language extractors may instead
    /// retain a declaration wrapper (for example, TypeScript's `export`
    /// statement) around the callable node. In that case the locator's named
    /// declaration path must match the declaration's structured FQ-name suffix.
    /// An anonymous locator never borrows the enclosing named declaration.
    pub(super) fn locator_exactly_names_unit(
        &self,
        locator: &SemanticLocator,
        unit: &crate::analyzer::CodeUnit,
    ) -> bool {
        let span = locator.anchor().span();
        let ranges = self.workspace.analyzer().ranges_of(unit);
        if ranges.iter().any(|range| {
            range.start_byte == span.start_byte() as usize
                && range.end_byte == span.end_byte() as usize
        }) {
            return true;
        }
        if !ranges.iter().any(|range| {
            range.start_byte <= span.start_byte() as usize
                && range.end_byte >= span.end_byte() as usize
        }) {
            return false;
        }

        let mut locator_names = Vec::new();
        for segment in locator.declaration().segments() {
            if segment.kind() == DeclarationSegmentKind::File {
                continue;
            }
            let Some(name) = segment.name() else {
                return false;
            };
            locator_names.push(name);
        }
        if locator_names.is_empty() {
            return false;
        }
        let unit_names = unit.fq_segment_texts();
        locator_names.len() <= unit_names.len()
            && unit_names[unit_names.len() - locator_names.len()..]
                .iter()
                .zip(locator_names)
                .all(|(unit_name, locator_name)| unit_name == locator_name)
    }

    pub(super) fn procedure_of_match(&mut self, seed: &SeedMatch) -> Vec<SemanticProcedureValue> {
        self.procedure_of_match_with_completeness(seed, false)
    }

    pub(super) fn procedure_of_match_with_completeness(
        &mut self,
        seed: &SeedMatch,
        file_local_completeness: bool,
    ) -> Vec<SemanticProcedureValue> {
        self.procedure_of_source_range_with_completeness(
            &seed.file,
            seed_range(seed),
            seed.facts.source_identity(),
            file_local_completeness,
        )
    }

    /// Return structured type-flow proof that a Python member call's receiver
    /// is exactly the builtin `str` class. The result is intentionally strict:
    /// a subclass, union, unknown flow, or more than one class atom remains
    /// open for the reviewed builtin-receiver assumption.
    pub(super) fn python_exact_builtin_str_receiver(
        &mut self,
        shape: &super::CallShapeValue,
    ) -> bool {
        let outcome = &shape.report.outcome;
        if crate::analyzer::common::language_for_file(&outcome.file)
            != crate::analyzer::Language::Python
        {
            return false;
        }
        let Some(receiver_range) = outcome.receiver_range else {
            return false;
        };
        let Some(member) = outcome.callee_name.as_deref() else {
            return false;
        };
        let Some(facts) = shape.facts.as_ref() else {
            return false;
        };
        let procedures =
            self.procedure_of_source_range(&outcome.file, outcome.range, facts.source_identity());
        let [procedure] = procedures.as_slice() else {
            return false;
        };
        let rows = self.class_set_rows(procedure);
        let mut matching = rows
            .iter()
            .filter(|row| row.range == receiver_range && row.member == member);
        let Some(row) = matching.next() else {
            return false;
        };
        matching.next().is_none()
            && row.class.as_deref() == Some("builtins.str")
            && row.origin == "external"
            && row.status == "known"
            && !row.guard_only
    }

    /// Return structured type-flow proof that a TypeScript member call's
    /// receiver is exactly the modeled builtin `String` class. TypeScript's
    /// reviewed policy deliberately accepts annotated and inferred `string`
    /// values under the typed `builtin_receiver_assumption` basis; unions,
    /// subclasses, and unknown flow remain open because they do not produce
    /// one exact external class row.
    pub(super) fn typescript_exact_builtin_string_receiver(
        &mut self,
        shape: &super::CallShapeValue,
    ) -> bool {
        self.exact_external_string_receiver(shape, crate::analyzer::Language::TypeScript)
    }

    /// Return structured proof for the JavaScript forms covered by the
    /// reviewed String obligations: an exact string/template literal or an
    /// unshadowed builtin `String(...)` call. A variable that happens to carry
    /// a string is intentionally not enough; JavaScript has no assumption
    /// basis for that flow.
    pub(super) fn javascript_exact_string_receiver(
        &mut self,
        shape: &super::CallShapeValue,
    ) -> bool {
        let outcome = &shape.report.outcome;
        if crate::analyzer::common::language_for_file(&outcome.file)
            != crate::analyzer::Language::JavaScript
        {
            return false;
        }
        let Some(receiver_range) = outcome.receiver_range else {
            return false;
        };
        let Some(source) = shape.source() else {
            return false;
        };
        let Some(form) = javascript_exact_receiver_form(source, receiver_range) else {
            return false;
        };
        if form == JavascriptExactReceiverForm::StringConstructor {
            return self.javascript_string_constructor_receiver(shape);
        }
        if form == JavascriptExactReceiverForm::Recovered {
            return self
                .exact_external_string_receiver(shape, crate::analyzer::Language::JavaScript);
        }
        if outcome.callee_name.is_none() {
            return false;
        }
        let Some(facts) = shape.facts.as_ref() else {
            return false;
        };
        if !self.source_generation_is_current(&outcome.file, facts.source_identity()) {
            return false;
        }
        crate::analyzer::semantic::type_flow::type_flow_adapter(
            crate::analyzer::Language::JavaScript,
        )
        .is_some_and(|adapter| adapter.exact_builtin_string_class(self.workspace))
    }

    fn javascript_string_constructor_receiver(&mut self, shape: &super::CallShapeValue) -> bool {
        let outcome = &shape.report.outcome;
        let Some(receiver_range) = outcome.receiver_range else {
            return false;
        };
        let Some(member) = outcome.callee_name.as_deref() else {
            return false;
        };
        let Some(facts) = shape.facts.as_ref() else {
            return false;
        };
        let procedures =
            self.procedure_of_source_range(&outcome.file, outcome.range, facts.source_identity());
        let [procedure] = procedures.as_slice() else {
            return false;
        };
        let rows = self.class_set_rows(procedure);
        let matching = rows
            .iter()
            .filter(|row| row.range == receiver_range && row.member == member);
        let mut has_external_string = false;
        for row in matching {
            if let Some(class) = row.class.as_deref() {
                if class == "String" && row.origin == "external" && !row.guard_only {
                    has_external_string = true;
                } else {
                    return false;
                }
            }
        }
        // `String(value)` converts every argument to a primitive string. The
        // class solver may retain an argument-flow unknown beside the exact
        // conversion atom, but that unknown cannot change the call result's
        // runtime class.
        has_external_string
    }

    fn exact_external_string_receiver(
        &mut self,
        shape: &super::CallShapeValue,
        language: crate::analyzer::Language,
    ) -> bool {
        let outcome = &shape.report.outcome;
        if crate::analyzer::common::language_for_file(&outcome.file) != language {
            return false;
        }
        let Some(receiver_range) = outcome.receiver_range else {
            return false;
        };
        let Some(member) = outcome.callee_name.as_deref() else {
            return false;
        };
        let Some(facts) = shape.facts.as_ref() else {
            return false;
        };
        let procedures =
            self.procedure_of_source_range(&outcome.file, outcome.range, facts.source_identity());
        let [procedure] = procedures.as_slice() else {
            return false;
        };
        let rows = self.class_set_rows(procedure);
        let mut matching = rows
            .iter()
            .filter(|row| row.range == receiver_range && row.member == member);
        let Some(row) = matching.next() else {
            return false;
        };
        matching.next().is_none()
            && row.class.as_deref() == Some("String")
            && row.origin == "external"
            && row.status == "known"
            && !row.guard_only
    }

    /// Resolve the exact enclosing procedure for a source-backed row whose
    /// originating structural seed is no longer available in the pipeline.
    /// The row's content identity keeps this lookup on the same source
    /// generation as its lexical and occurrence facts.
    pub(super) fn procedure_of_source_range(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        source_identity: ContentIdentity,
    ) -> Vec<SemanticProcedureValue> {
        self.procedure_of_source_range_with_completeness(file, range, source_identity, false)
    }

    fn procedure_of_source_range_with_completeness(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
        source_identity: ContentIdentity,
        file_local_completeness: bool,
    ) -> Vec<SemanticProcedureValue> {
        let ranges = [range];
        let Ok((artifact, source, quality)) =
            self.materialize_with_completeness(file, file_local_completeness)
        else {
            return Vec::new();
        };
        if source_identity != artifact.key().revision().content() {
            self.push_source_generation_changed(file);
            return Vec::new();
        }
        let quality = quality.combine(&self.capability_quality(
            file,
            artifact.as_ref(),
            &[SemanticCapability::Procedures],
        ));
        // The shared lookup subtracts language-supplied ownership holes
        // before this consumer chooses the smallest enclosing procedure.
        let lookup = procedures_for_source_ranges(
            &artifact,
            &ranges,
            usize::MAX,
            self.cancellation.unwrap_or(&self.uncancelled),
        );
        self.traversal_steps = self.traversal_steps.saturating_add(lookup.examined);
        self.finish_procedure_range_lookup(
            file,
            source,
            quality,
            lookup.handles,
            lookup.status,
            ProcedureRangeLookupDiagnostics {
                file_local_completeness,
                budget_reason: "enclosing-procedure lookup",
                cancellation_message: "enclosing-procedure lookup was cancelled",
            },
        )
    }

    /// Rank each range's base candidates without acquiring executable views.
    /// Optional index storage is released before the caller can select those
    /// views. `visitor_retained_bytes` covers the caller's accumulation buffers
    /// that coexist with the index. A refusal invalidates earlier visits;
    /// publish only after success.
    pub(super) fn visit_procedure_candidates_of_source_ranges(
        &mut self,
        file: &ProjectFile,
        ranges: &[crate::analyzer::Range],
        source_identity: ContentIdentity,
        visitor_retained_bytes: usize,
        mut visit: impl FnMut(crate::analyzer::Range, Vec<ProcedureHandle>),
    ) -> Option<()> {
        let (artifact, source, quality) = self.materialize(file).ok()?;
        if source_identity != artifact.key().revision().content() {
            self.push_source_generation_changed(file);
            return None;
        }
        let quality = quality.combine(&self.capability_quality(
            file,
            artifact.as_ref(),
            &[SemanticCapability::Procedures],
        ));
        let diagnostics = ProcedureRangeLookupDiagnostics {
            file_local_completeness: false,
            budget_reason: "enclosing-procedure lookup",
            cancellation_message: "enclosing-procedure lookup was cancelled",
        };
        // Compare total work, including index construction and searches.
        // For tiny procedure sets, searches alone cost more than a scan;
        // increasing the usage count cannot amortize that disadvantage.
        let procedures = artifact.procedures().len();
        let sort_passes = (usize::BITS - procedures.saturating_sub(1).leading_zeros()) as usize;
        let scan_work = procedures.saturating_mul(2).saturating_mul(ranges.len());
        let index_work = procedures
            .saturating_mul(sort_passes.saturating_add(3))
            .saturating_add(ranges.len().saturating_mul(1 + 4 * sort_passes.max(1)));
        let index_bytes = if index_work < scan_work {
            match ProcedureSourceRangeIndex::reservation_bytes(artifact.procedures().len()) {
                Ok(bytes) => bytes.checked_add(visitor_retained_bytes),
                Err(error) => {
                    debug_assert_eq!(error, SemanticArtifactLeaseError::RetainedBytesOverflow);
                    None
                }
            }
        } else {
            None
        };
        // The index is optional. A capacity miss selects non-refusing scans
        // instead of changing whether this file can return complete results.
        // Seed-unit merging treats a peak equal to the cap as exhaustion;
        // optional scratch must stay strictly below that retry threshold.
        let index_grant = index_bytes.and_then(|bytes| {
            if bytes
                >= self
                    .limits
                    .max_retained_bytes
                    .saturating_sub(self.physical_retained_bytes())
            {
                return None;
            }
            if !self.try_active_retained_bytes_fit(bytes) {
                return None;
            }
            let reservation = if let Some(window) = self.artifact_window.as_ref() {
                match window.try_reserve_precharged_other_live_bytes(bytes) {
                    Ok(reservation) => Some(reservation),
                    Err(_) => {
                        self.release_unrecorded_active_reservation();
                        return None;
                    }
                }
            } else {
                None
            };
            Some((bytes, reservation))
        });
        // An earlier mandatory failure remains a refusal; an optional index
        // miss does not mark either the context or its window incomplete.
        if !self.artifact_window_fits(file) {
            return None;
        }
        let Some((index_bytes, index_reservation)) = index_grant else {
            for range in ranges {
                let lookup = procedures_for_source_ranges(
                    &artifact,
                    &[*range],
                    usize::MAX,
                    self.cancellation.unwrap_or(&self.uncancelled),
                );
                self.traversal_steps = self.traversal_steps.saturating_add(lookup.examined);
                if lookup.status != ProcedureRangeLookupStatus::Complete {
                    self.finish_procedure_range_lookup(
                        file,
                        source,
                        quality,
                        Vec::new(),
                        lookup.status,
                        diagnostics,
                    );
                    return None;
                }
                let (procedures, _) =
                    self.rank_procedure_lookup(file, lookup.handles, quality.clone(), false);
                visit(*range, procedures);
            }
            return Some(());
        };
        // Charge the index only through ranking. Executable acquisition is
        // a separate caller phase, after this storage and grant are dropped.
        self.record_active_retained_bytes(index_bytes);
        // Own the token so candidate finishing can mutably use this context
        // while the index's progress tracker stays live.
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled).clone();
        let mut progress = ProcedureLookupProgress::new(usize::MAX, &cancellation);
        let result = (|| {
            let index = ProcedureSourceRangeIndex::new(&artifact, &mut progress)?;
            assert!(
                index.retained_bytes() <= index_bytes,
                "procedure index exceeded its pre-allocation reservation"
            );
            for range in ranges {
                let handles = index.lookup(range, &mut progress)?;
                let procedures = self
                    .rank_procedure_lookup(file, handles, quality.clone(), false)
                    .0;
                visit(*range, procedures);
            }
            Ok(())
        })();
        self.active_retained_bytes = self
            .active_retained_bytes
            .checked_sub(index_bytes)
            .expect("live procedure index bytes are charged until lookup completes");
        self.active_reservation.release(index_bytes);
        drop(index_reservation);
        self.traversal_steps = self.traversal_steps.saturating_add(progress.examined);
        match result {
            Ok(()) => Some(()),
            Err(status) => {
                self.finish_procedure_range_lookup(
                    file,
                    source,
                    quality,
                    Vec::new(),
                    status,
                    diagnostics,
                );
                None
            }
        }
    }

    fn finish_procedure_range_lookup(
        &mut self,
        file: &ProjectFile,
        source: SemanticSourceSnapshot,
        quality: SemanticQueryQuality,
        handles: Vec<ProcedureHandle>,
        status: ProcedureRangeLookupStatus,
        diagnostics: ProcedureRangeLookupDiagnostics,
    ) -> Vec<SemanticProcedureValue> {
        match status {
            ProcedureRangeLookupStatus::Complete => self.finish_procedure_lookup(
                file,
                source,
                handles,
                quality,
                diagnostics.file_local_completeness,
            ),
            ProcedureRangeLookupStatus::BudgetExhausted => {
                self.exhaust_traversal_budget(file, diagnostics.budget_reason);
                Vec::new()
            }
            ProcedureRangeLookupStatus::Cancelled => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::Cancelled,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    diagnostics.cancellation_message,
                );
                Vec::new()
            }
            ProcedureRangeLookupStatus::SourceChanged => {
                self.push_source_generation_changed(file);
                Vec::new()
            }
        }
    }

    fn program_point_of_match(&mut self, seed: &SeedMatch) -> Vec<SemanticProgramPointValue> {
        let procedures = self.procedure_of_match(seed);
        let identity =
            StructuralNodeIdentity::new(seed.facts.source_identity(), seed.fact_match.node);
        let is_await = seed.facts.node(seed.fact_match.node).kind
            == brokk_bifrost_core::analyzer::structural::kinds::NormalizedKind::Await;
        let mut points = Vec::new();
        for procedure in procedures {
            // Await selection uses the observed suspend event below.
            // Uniqueness depends on the complete point inventory, even
            // when one point has an exact structural source mapping.
            let quality = procedure.quality.combine(&self.capability_quality(
                &procedure.file,
                procedure.handle.artifact().as_ref(),
                &[SemanticCapability::ProgramPoints],
            ));
            let semantics = procedure.handle.semantics();
            // The shared selector owns the source mapping; this loop only
            // charges the pipeline's traversal budget per examined point and
            // event.
            let file = &procedure.file;
            let Some(ids) = brokk_bifrost_analysis::program_point_selection::source_mapped_points(
                semantics,
                identity,
                is_await,
                &mut |operation| self.charge_consumer_traversal(file, 1, operation),
            ) else {
                return Vec::new();
            };
            for id in ids {
                if let Some(mut value) = procedure.point_value(id) {
                    value.quality = quality.clone();
                    points.push(value);
                }
            }
        }
        if points.len() == 1 {
            return points;
        }
        let mapped_ids = points
            .iter()
            .map(|point| point.handle.id())
            .collect::<Vec<_>>();
        let purpose = if is_await {
            "unique AsyncSuspend point"
        } else {
            "unique source-mapped point"
        };
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
            Incompleteness::Content,
            CodeQueryDiagnosticImpact::Incomplete,
            &seed.file,
            &brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "program-point-of requires a {purpose} for structural node {:?}; matched program point ids: {mapped_ids:?}",
                    seed.fact_match.node
                ),
                format_args!(
                    "program-point-of requires a {purpose} for structural node {:?}",
                    seed.fact_match.node
                ),
                mapped_ids.iter(),
            ),
        );
        Vec::new()
    }

    fn program_point_by_id(
        &mut self,
        procedure: &SemanticProcedureValue,
        id: &str,
    ) -> Vec<SemanticProgramPointValue> {
        if !self.source_generation_is_current(
            &procedure.file,
            procedure.handle.artifact().key().revision().content(),
        ) {
            return Vec::new();
        }
        let quality = procedure.quality.combine(&self.capability_quality(
            &procedure.file,
            procedure.handle.artifact().as_ref(),
            &[SemanticCapability::ProgramPoints],
        ));
        let mut points = Vec::new();
        for point in procedure.handle.semantics().points() {
            if !self.charge_consumer_traversal(&procedure.file, 1, "program-point ID selection") {
                return Vec::new();
            }
            let handle = procedure
                .handle
                .point_handle(point.id)
                .expect("a validated procedure owns its points");
            if program_point_wire_id(&handle) != id {
                continue;
            }
            points.push(SemanticProgramPointValue {
                handle,
                file: procedure.file.clone(),
                source: procedure.source.clone(),
                quality: quality.clone(),
            });
        }
        if points.len() == 1 {
            return points;
        }
        let matched_ids = points
            .iter()
            .map(|point| point.handle.id())
            .collect::<Vec<_>>();
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
            Incompleteness::Content,
            CodeQueryDiagnosticImpact::Incomplete,
            &procedure.file,
            &brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "program-point-by-id requires one content-scoped point {id:?} in procedure {}; matched program point ids: {matched_ids:?}",
                    procedure.wire_id()
                ),
                format_args!(
                    "program-point-by-id requires one content-scoped point {id:?} in procedure {}",
                    procedure.wire_id()
                ),
                matched_ids.iter(),
            ),
        );
        Vec::new()
    }

    pub(super) fn seed_generation_is_current(&mut self, seed: &SeedMatch) -> bool {
        self.source_generation_is_current(&seed.file, seed.facts.source_identity())
    }

    fn source_generation_is_current(
        &mut self,
        file: &ProjectFile,
        identity: ContentIdentity,
    ) -> bool {
        let Some(variant) = self.workspace.analyzer().selected_parse_variant(file) else {
            self.push_source_generation_changed(file);
            return false;
        };
        let current = self.indexed_source_identities.read_mut(
            &memo_attribution(self.workspace.analyzer()),
            |identities| {
                *identities.entry(file.clone()).or_insert_with(|| {
                    self.workspace
                        .analyzer()
                        .indexed_source(file)
                        .map(|source| {
                            ContentIdentity::from_source_bytes(
                                source.as_bytes(),
                                file.language(),
                                variant,
                            )
                        })
                })
            },
        );
        if current == Some(identity) {
            return true;
        }
        self.push_source_generation_changed(file);
        false
    }

    /// Inventory references are the complete result of this producing step.
    /// Python reuses its adapter inventory; other adapters retain the existing
    /// path until they expose the same pre-lowering inventory hook.
    pub(super) fn procedure_references(
        &mut self,
        file: &ProjectFile,
    ) -> Vec<SemanticProcedureReferenceValue> {
        let Some(provider) = self.workspace.program_semantics_provider_for_file(file) else {
            return Vec::new();
        };
        let source = provider
            .current_artifact_source(file, self.limits.max_source_bytes)
            .and_then(|source| source.on_budget(&self.budget));
        let snapshot = match source {
            Ok(Ok(snapshot)) => snapshot,
            Ok(Err(exceeded)) => {
                self.budget_exhausted = true;
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &exceeded.to_string(),
                );
                return Vec::new();
            }
            Err(error) => {
                let refusal = ArtifactUnavailable::from_provider_error(&error);
                self.push_diagnostic(
                    refusal.code,
                    refusal.cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &error.to_string(),
                );
                return Vec::new();
            }
        };
        let key = snapshot.key().clone();
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        let outcome = provider.procedure_inventory(file, &mut request);
        let outcome = match outcome {
            Ok(Some(outcome)) => outcome,
            Ok(None) => return Vec::new(),
            Err(error) => {
                let refusal = ArtifactUnavailable::from_provider_error(&error);
                self.push_diagnostic(
                    refusal.code,
                    refusal.cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &error.to_string(),
                );
                return Vec::new();
            }
        };
        if !outcome.is_complete() {
            self.push_diagnostic_with_cause(
                Self::partial_outcome_code(&outcome),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                "procedure identity inventory did not complete",
            );
        }
        let Some(identities) = outcome.available_value() else {
            return Vec::new();
        };
        let Some(source) = self.workspace.analyzer().indexed_source(file) else {
            return Vec::new();
        };
        let Some(variant) = self.workspace.analyzer().selected_parse_variant(file) else {
            self.push_source_generation_changed(file);
            return Vec::new();
        };
        if ContentIdentity::from_source_bytes(source.as_bytes(), file.language(), variant)
            != key.revision().content()
        {
            self.push_source_generation_changed(file);
            return Vec::new();
        }
        let source = SemanticSourceSnapshot::new(source);
        identities
            .iter()
            .map(|entry| {
                let locator = &entry.locator;
                let kind = entry.kind;
                let wire_id =
                    crate::analyzer::semantic::SemanticProcedureReference::public_digest_for(
                        &key, locator,
                    )
                    .to_string();
                let span = locator.anchor().span();
                let range = super::render::range_for_offsets(
                    &source.source,
                    &source.line_starts,
                    span.start_byte() as usize,
                    span.end_byte() as usize,
                );
                SemanticProcedureReferenceValue {
                    file: file.clone(),
                    key: key.clone(),
                    locator: locator.clone(),
                    source_range_holes: entry.source_range_holes.clone().into_boxed_slice(),
                    byte_span: span.start_byte() as usize..span.end_byte() as usize,
                    public: CodeQueryProcedure {
                        id: wire_id,
                        artifact_id: key.public_fingerprint().to_string(),
                        path: crate::path_utils::rel_path_string(file),
                        language: crate::analyzer::common::language_for_file(file).config_label(),
                        dialect: key.language().stable_label(),
                        procedure_kind: kind.label(),
                        range,
                        evidence: CodeQuerySemanticEvidence::new(
                            CodeQuerySemanticProof::Proven,
                            CodeQuerySemanticCompleteness::Complete,
                            None,
                        ),
                    },
                }
            })
            .collect()
    }

    /// Producer identity checks contain no executable rows and need not
    /// prevent the next consuming step from opening its first file window.
    pub(super) fn finish_reference_inventory(&mut self) {
        if self.cache.is_empty() {
            self.indexed_source_identities = CaptureScopedMemo::default();
        }
    }

    pub(super) fn resolve_point_reference(
        &mut self,
        reference: &SemanticProgramPointReferenceValue,
    ) -> Option<SemanticProgramPointValue> {
        let procedure = self.resolve_procedure_reference(&reference.procedure)?;
        let point = procedure.point_value(reference.id)?;
        if point.public().id != reference.public.id || point.byte_span() != reference.byte_span {
            self.push_source_generation_changed(&reference.procedure.file);
            return None;
        }
        Some(point)
    }

    pub(super) fn resolve_edge_reference(
        &mut self,
        reference: &SemanticControlEdgeReferenceValue,
    ) -> Option<SemanticControlEdgeValue> {
        let procedure = self.resolve_procedure_reference(&reference.procedure)?;
        let edge = procedure.edge_value(reference.id)?;
        if edge.public().id != reference.public.id || edge.byte_span() != reference.byte_span {
            self.push_source_generation_changed(&reference.procedure.file);
            return None;
        }
        Some(edge)
    }

    pub(super) fn resolve_procedure_reference(
        &mut self,
        reference: &SemanticProcedureReferenceValue,
    ) -> Option<SemanticProcedureValue> {
        let (artifact, source, quality) = self.materialize(&reference.file).ok()?;
        if artifact.key() != &reference.key {
            self.push_source_generation_changed(&reference.file);
            return None;
        }
        let Some(id) = artifact.procedure_id(&reference.locator) else {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::NoEnclosingProcedure,
                Incompleteness::Content,
                CodeQueryDiagnosticImpact::Incomplete,
                &reference.file,
                "referenced procedure is unavailable in this materialization",
            );
            return None;
        };
        Some(SemanticProcedureValue {
            handle: self.select_procedure(
                &reference.file,
                artifact
                    .procedure_handle(id)
                    .expect("indexed procedure exists"),
            )?,
            file: reference.file.clone(),
            source,
            quality,
        })
    }

    /// Source syntax can retain positions while the producer explicitly
    /// withholds its formal or capture inventory. Preserve that refusal;
    /// unrelated body and value-scoped gaps do not veto this certificate.
    pub(super) fn source_callable_inputs_available(
        &mut self,
        file: &ProjectFile,
        procedure: &ProcedureHandle,
    ) -> bool {
        use crate::analyzer::semantic::{SemanticGapKind, SemanticGapSubject};
        let mut refusals = Vec::new();
        let mut budget_refused = false;
        for gap in procedure.semantics().gaps() {
            if self.source_callable_scope_step(file).is_err() {
                return false;
            }
            if gap.subject == SemanticGapSubject::Procedure
                && matches!(
                    gap.capability,
                    SemanticCapability::ParameterFlow | SemanticCapability::Captures
                )
            {
                budget_refused |= gap.kind == SemanticGapKind::ExceededBudget;
                refusals.push(format!(
                    "{} {}: {}",
                    gap.capability.label(),
                    gap.kind.label(),
                    gap.detail,
                ));
            }
        }
        if refusals.is_empty() {
            return true;
        }
        self.budget_exhausted |= budget_refused;
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            if budget_refused {
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            } else {
                Incompleteness::Content
            },
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            &brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                format_args!(
                    "selected source callable input inventory is incomplete: {refusals:?}"
                ),
                format_args!("selected source callable input inventory is incomplete"),
                refusals.iter(),
            ),
        );
        false
    }

    /// Rehydrate a selected source procedure by its complete semantic key.
    /// The locator is checked as part of the same selected-arm identity; a
    /// procedure ordinal from another materialization cannot stand in for it.
    pub(super) fn selected_source_procedure(
        &mut self,
        key: &brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
        locator: &SemanticLocator,
    ) -> Option<SemanticProcedureValue> {
        if locator.mount()
            != WorkspaceMountId::from_root(self.workspace.analyzer().project().root())
        {
            return None;
        }
        let file = super::witness_projection::locator_file(self.workspace, locator);
        let (artifact, source, quality) = self.materialize(&file).ok()?;
        if !quality.is_complete() {
            return None;
        }
        if artifact.key() != &key.0 {
            self.push_source_generation_changed(&file);
            return None;
        }
        let handle = self.select_procedure(&file, artifact.procedure_handle(key.1)?)?;
        if handle.durable_key() != *key {
            return None;
        }
        if handle.semantics().locator() != locator {
            return None;
        }
        Some(SemanticProcedureValue {
            handle,
            file,
            source,
            quality,
        })
    }

    fn procedure_of_declaration(
        &mut self,
        declaration: &DeclarationValue,
    ) -> Vec<SemanticProcedureValue> {
        self.procedure_of_declaration_with_completeness(declaration, false)
    }

    pub(super) fn procedure_of_declaration_with_completeness(
        &mut self,
        declaration: &DeclarationValue,
        file_local_completeness: bool,
    ) -> Vec<SemanticProcedureValue> {
        let file = declaration.unit.source();
        let Ok((artifact, source, quality)) =
            self.materialize_with_completeness(file, file_local_completeness)
        else {
            return Vec::new();
        };
        let quality = quality.combine(&self.capability_quality(
            file,
            artifact.as_ref(),
            &[SemanticCapability::Procedures],
        ));
        let lookup = procedures_for_definition_with_limits(
            self.workspace.analyzer(),
            &declaration.unit,
            &artifact,
            usize::MAX,
            self.cancellation.unwrap_or(&self.uncancelled),
        );
        self.traversal_steps = self.traversal_steps.saturating_add(lookup.examined);
        self.finish_procedure_range_lookup(
            file,
            source,
            quality,
            lookup.handles,
            lookup.status,
            ProcedureRangeLookupDiagnostics {
                file_local_completeness,
                budget_reason: "declaration-to-procedure lookup",
                cancellation_message: "declaration-to-procedure lookup was cancelled",
            },
        )
    }

    /// Resolve one workspace declaration to one exact request-retained
    /// procedure handle. Consumers that prove an interprocedural identity must
    /// not pick one body when an enclosing/declaration lookup remains
    /// ambiguous.
    pub(super) fn unique_procedure_of_declaration(
        &mut self,
        declaration: &DeclarationValue,
    ) -> Option<ProcedureHandle> {
        let mut procedures = self.procedure_of_declaration(declaration);
        if procedures.len() != 1 || !procedures[0].quality.is_complete() {
            return None;
        }
        Some(procedures.remove(0).handle)
    }

    pub(super) fn java_expression_lambda_result_use(
        &mut self,
        analyzer: &dyn crate::analyzer::IAnalyzer,
        file: &ProjectFile,
        source: &str,
        range: crate::analyzer::Range,
    ) -> Option<crate::analyzer::JavaCallResultUse> {
        const OPERATION: &str = "Java expression-lambda result use";
        if !self.charge_consumer_traversal(file, 0, OPERATION) {
            return None;
        }
        let available = usize::MAX;
        let mut remaining = available;
        let result = crate::analyzer::languages::language_support_for_hook(
            crate::analyzer::Language::Java,
            "java_expression_lambda_result_use",
        )?
        .java_expression_lambda_result_use(
            analyzer,
            self.semantic_model_input.snapshot().map(Arc::as_ref),
            file,
            source,
            range,
            &mut remaining,
            self.cancellation.unwrap_or(&self.uncancelled),
        );
        let spent = if result.is_none() && remaining == 0 {
            available.saturating_add(1)
        } else {
            available - remaining
        };
        self.charge_consumer_traversal(file, spent, OPERATION)
            .then_some(result)
            .flatten()
    }

    /// Record visits to rows in an already retained artifact. Visits are
    /// non-refusing telemetry; resident refusal and cancellation still stop
    /// consumers of unavailable or interrupted input.
    pub(super) fn charge_consumer_traversal(
        &mut self,
        file: &ProjectFile,
        steps: usize,
        operation: &str,
    ) -> bool {
        self.charge_consumer_traversal_cause(file, steps, operation)
            .is_ok()
    }

    /// [`Self::charge_consumer_traversal`] with the refusal's cause: an
    /// earlier resident refusal is Budget even when the token was cancelled
    /// afterwards.
    pub(super) fn charge_consumer_traversal_cause(
        &mut self,
        file: &ProjectFile,
        steps: usize,
        operation: &str,
    ) -> Result<(), DerivationExecutionCause> {
        if self.budget_exhausted {
            return Err(DerivationExecutionCause::Budget);
        }
        if self
            .cancellation
            .is_some_and(CancellationToken::is_cancelled)
        {
            self.push_diagnostic(
                CodeQueryDiagnosticCode::Cancelled,
                Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                &format!("semantic traversal was cancelled during {operation}"),
            );
            return Err(DerivationExecutionCause::Cancelled);
        }

        self.traversal_steps = self.traversal_steps.saturating_add(steps);
        Ok(())
    }

    fn cfg_entry(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Option<SemanticProgramPointValue> {
        let quality = procedure.quality.combine(&self.capability_quality(
            &procedure.file,
            procedure.handle.artifact().as_ref(),
            &[
                SemanticCapability::ProgramPoints,
                SemanticCapability::EntryBoundary,
            ],
        ));
        procedure
            .handle
            .point_handle(procedure.handle.semantics().entry_point())
            .map(|handle| SemanticProgramPointValue {
                handle,
                file: procedure.file.clone(),
                source: procedure.source.clone(),
                quality,
            })
    }

    fn cfg_exits(&mut self, procedure: &SemanticProcedureValue) -> Vec<SemanticProgramPointValue> {
        let quality = procedure.quality.combine(&self.capability_quality(
            &procedure.file,
            procedure.handle.artifact().as_ref(),
            &[
                SemanticCapability::ProgramPoints,
                SemanticCapability::NormalExitBoundary,
                SemanticCapability::ExceptionalExitBoundary,
            ],
        ));
        let semantics = procedure.handle.semantics();
        let ids = [
            semantics.normal_exit_point(),
            semantics.exceptional_exit_point(),
        ];
        let mut seen = HashSet::default();
        ids.into_iter()
            .filter(|id| seen.insert(*id))
            .filter_map(|id| procedure.handle.point_handle(id))
            .map(|handle| SemanticProgramPointValue {
                handle,
                file: procedure.file.clone(),
                source: procedure.source.clone(),
                quality: quality.clone(),
            })
            .collect()
    }

    fn cfg_successor_edges(
        &mut self,
        point: &SemanticProgramPointValue,
        max_outputs: usize,
    ) -> Vec<SemanticControlEdgeValue> {
        self.cfg_edges(point, true, max_outputs)
    }

    fn cfg_predecessor_edges(
        &mut self,
        point: &SemanticProgramPointValue,
        max_outputs: usize,
    ) -> Vec<SemanticControlEdgeValue> {
        self.cfg_edges(point, false, max_outputs)
    }

    fn cfg_edge_source(
        &mut self,
        edge: &SemanticControlEdgeValue,
    ) -> Option<SemanticProgramPointValue> {
        self.cfg_edge_endpoint(edge, true)
    }

    fn cfg_edge_target(
        &mut self,
        edge: &SemanticControlEdgeValue,
    ) -> Option<SemanticProgramPointValue> {
        self.cfg_edge_endpoint(edge, false)
    }

    pub(super) fn take_diagnostics(&mut self) -> Vec<CodeQueryDiagnostic> {
        self.refresh_resident_refusal();
        let owner = self.workspace.retention_budget().clone();
        let evaluation = brokk_bifrost_core::analyzer::carried_context::current_evaluation();
        let resident_refusals = evaluation
            .as_ref()
            .map(|evaluation| evaluation.resident_refusals());
        brokk_bifrost_core::profiling::note_with(|| {
            let counted = resident_refusals
                .map(|count| format!(" resident_refusals={count}"))
                .unwrap_or_default();
            format!(
                "semantic_retention{counted} effective_capacity={}",
                owner
                    .capacity_bytes()
                    .saturating_sub(owner.process_required_bytes())
            )
        });
        // These query-local ledgers disappear before the enclosing unit closes.
        // Observe their sticky state while it is still available.
        if self.budget.refusal_count() > 0 || self.work().budget_exhausted {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=budget:semantic refusals={} exhausted={}",
                    file!(),
                    line!(),
                    self.budget.refusal_count(),
                    self.work().budget_exhausted
                )
            });
            self.mark_execution_dependent();
        }
        if let Some(evaluation) = &evaluation {
            static RESIDENT_REFUSALS: brokk_bifrost_core::profiling::CounterSite =
                brokk_bifrost_core::profiling::CounterSite::new("semantic.resident_refusals");
            RESIDENT_REFUSALS.add(evaluation.take_resident_refusal_delta());
        }
        self.reporting.reported.clear();
        self.exhausted_reasons.clear();
        let mut diagnostics = std::mem::take(&mut self.diagnostics);
        self.diagnostics_generation = self
            .diagnostics_generation
            .checked_add(1)
            .expect("diagnostic generation overflow");
        diagnostics.extend(self.typestate.take_diagnostics());
        diagnostics.extend(self.value_flow.take_diagnostics());
        diagnostics.extend(self.taint.take_diagnostics());
        diagnostics.extend(self.type_flow.take_diagnostics());
        if self.resident_refused {
            for diagnostic in &mut diagnostics {
                if diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted {
                    let counted = resident_refusals
                        .map(|count| format!("resident_refusals={count} "))
                        .unwrap_or_default();
                    diagnostic.message =
                        diagnostic
                            .message
                            .clone()
                            .with_reserved_suffix(format_args!(
                                "; {counted}effective_capacity={}",
                                owner
                                    .capacity_bytes()
                                    .saturating_sub(owner.process_required_bytes())
                            ));
                }
            }
        }
        diagnostics
    }

    #[cfg(test)]
    pub(super) fn resident_for_test(&self) -> (SemanticWork, usize) {
        (self.budget.resident(), self.physical_retained_bytes())
    }

    pub(super) fn work(&self) -> CodeQuerySemanticWork {
        let used = self.budget.used();
        CodeQuerySemanticWork {
            materialization_attempts: saturating_u64(self.attempts),
            unique_materialized_files: saturating_u64(self.materialized_files.len()),
            request_cache_hits: saturating_u64(self.cache_hits),
            source_bytes: saturating_u64(used.source_bytes),
            procedures: saturating_u64(used.procedures),
            blocks: saturating_u64(used.blocks),
            program_points: saturating_u64(used.program_points),
            values: saturating_u64(used.values),
            allocations: saturating_u64(used.allocations),
            call_sites: saturating_u64(used.call_sites),
            memory_locations: saturating_u64(used.memory_locations),
            captures: saturating_u64(used.captures),
            source_mappings: saturating_u64(used.source_mappings),
            evidence: saturating_u64(used.evidence),
            gaps: saturating_u64(used.gaps),
            events: saturating_u64(used.events),
            control_edges: saturating_u64(used.control_edges),
            nested_entries: saturating_u64(used.nested_entries),
            retained_bytes: saturating_u64(self.peak_retained_bytes),
            cumulative: used,
            resident_peaks: self.budget.resident_peak(),
            root_work_peaks: self.budget.root_work_peak(),
            resident_nested_entries_peak: saturating_u64(
                self.budget.resident_peak().nested_entries,
            ),
            resident_retained_bytes_peak: saturating_u64(self.peak_retained_bytes),
            traversal_steps: saturating_u64(self.traversal_steps),
            budget_exhausted: self.semantic_limit_reached
                || self.budget_exhausted
                || self.typestate.semantic_budget_exhausted()
                || self.value_flow.semantic_budget_exhausted()
                || self.value_flow.query_budget_exhausted()
                || self.type_flow.semantic_budget_exhausted(),
            typestate: self.typestate.work(),
            value_flow: self.value_flow.work(),
            type_flow: self.type_flow.work(),
            effects: self.effect_work,
        }
    }

    pub(super) fn typestate_findings(
        &mut self,
        procedure: &SemanticProcedureValue,
        protocol_ref: &ProtocolRef,
    ) -> Vec<SemanticTypestateFindingValue> {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.typestate.findings(
            self.workspace,
            self.workspace_generation,
            self.analysis_context,
            procedure,
            protocol_ref,
            &mut self.budget,
            self.typestate_limits,
            cancellation,
            self.semantic_model_input.clone(),
        )
    }

    pub(super) fn modeled_task_spawns(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Vec<ModeledTaskSpawn> {
        let rust_provider = self
            .workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Rust);
        let Some(rust_provider) = rust_provider else {
            return Vec::new();
        };
        let Some(facts) = rust_provider.structural_facts(&procedure.file) else {
            return Vec::new();
        };
        let spawn_ranges = facts
            .nodes()
            .iter()
            .filter(|node| node.kind == crate::structural::NormalizedKind::ConcurrentSpawn)
            .map(|node| (node.range.start_byte, node.range.end_byte))
            .collect::<HashSet<_>>();
        if spawn_ranges.is_empty() {
            return Vec::new();
        }

        let mut spawns = Vec::new();
        let mut pending_diagnostics = Vec::new();
        for site in procedure.handle.semantics().call_sites() {
            let Some(mapping) = procedure.handle.semantics().source_mapping(site.source) else {
                continue;
            };
            let span = mapping.locator.anchor().span();
            let source_file =
                super::witness_projection::locator_file(self.workspace, &mapping.locator);
            if source_file != procedure.file
                || !spawn_ranges.contains(&(span.start_byte() as usize, span.end_byte() as usize))
            {
                continue;
            }
            let call = procedure
                .handle
                .call_site_handle(site.id)
                .expect("validated task spawn call resolves");
            let call_range = crate::analyzer::Range {
                start_byte: span.start_byte() as usize,
                end_byte: span.end_byte() as usize,
                start_line: span.start().line() as usize + 1,
                end_line: span.end().line() as usize + 1,
            };
            let (dispatch, dispatch_incompleteness) =
                self.dispatch_at_source_with_cause(&procedure.file, call_range);
            let exact_target = match (
                dispatch.coverage.is_exhaustive(),
                dispatch.unnamed_boundaries.is_empty(),
                dispatch.arms.as_slice(),
            ) {
                (true, true, [arm]) if arm.proof == DispatchProof::Proven => {
                    arm.external_callee_identity.as_ref().and_then(|identity| {
                        let target = arm.unmaterialized_target.as_ref().filter(|target| {
                            target.has_resolver_owned_call_shape()
                                && target.owner_fqn() == identity.owner_fqn()
                                && target.member() == identity.member()
                        });
                        let call_shape = target
                            .map(|target| (target.has_receiver(), target.arity()))
                            .or_else(|| {
                                arm.exact_external_target
                                    .as_ref()
                                    .map(|target| (target.has_receiver(), target.parameter_count()))
                            });
                        call_shape.map(|(has_receiver, parameter_count)| {
                            (identity.clone(), has_receiver, parameter_count, target)
                        })
                    })
                }
                _ => None,
            };
            let Some((identity, has_receiver, parameter_count, target)) = exact_target else {
                pending_diagnostics.push((
                    (
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        dispatch_incompleteness,
                    ),
                    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "task spawn has no unique exact external target: {dispatch:#?}"
                        ),
                        format_args!("task spawn has no unique exact external target"),
                        std::iter::once(&dispatch),
                    ),
                ));
                continue;
            };
            let Some(active_models) = self
                .semantic_model_input
                .snapshot()
                .map(|snapshot| snapshot.active_models())
            else {
                pending_diagnostics.push((
                    (
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        Incompleteness::Content,
                    ),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn model lookup has no active model snapshot for {}.{}",
                        identity.owner_fqn(),
                        identity.member(),
                    ),
                ));
                continue;
            };
            let matched = if let Some(target) = target {
                active_models.procedure_summaries_for_external_target(target)
            } else {
                crate::analyzer::semantic_model::procedure_summaries_with_workspace_domain(
                    self.analyzer(),
                    active_models,
                    crate::analyzer::i_analyzer::current_query_cancellation().as_ref(),
                    ProcedureSummaryMemberKey::new(
                        identity.language().config_label(),
                        identity.owner_fqn(),
                        identity.member(),
                        has_receiver,
                        parameter_count,
                    )
                    .with_ruby_member_domain(identity.ruby_is_static()),
                )
            };
            if let SemanticModelMatchDisposition::Open(open) = matched.disposition {
                let incompleteness = crate::analyzer::semantic_model::SemanticModelOverlay::open_read_incompleteness(open)
                    .execution_cause()
                    .map_or(Incompleteness::Content, Incompleteness::Operational);
                if open.is_execution_dependent() {
                    self.join_reuse(EXECUTION_DEPENDENT);
                }
                let code = if open.is_cancellation() {
                    CodeQueryDiagnosticCode::Cancelled
                } else {
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial
                };
                pending_diagnostics.push((
                    (code, incompleteness),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn model lookup is open for {}.{}: {}",
                        identity.owner_fqn(),
                        identity.member(),
                        open.reason,
                    ),
                ));
                continue;
            }
            if matched.disposition == SemanticModelMatchDisposition::Conflict {
                pending_diagnostics.push((
                    (CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn model lookup is ambiguous for {}.{} (receiver={has_receiver}, parameter_count={parameter_count})",
                        identity.owner_fqn(),
                        identity.member(),
                    ),
                ));
                continue;
            }
            if matched.applicability != ProcedureSummaryApplicability::Complete {
                pending_diagnostics.push((
                    (
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        Incompleteness::Content,
                    ),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn model applicability is incomplete for {}.{}",
                        identity.owner_fqn(),
                        identity.member()
                    ),
                ));
                continue;
            }
            let Some(selected) = matched.records.first() else {
                pending_diagnostics.push((
                    (CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn has no reviewed model for {}.{} (receiver={has_receiver}, parameter_count={parameter_count})",
                        identity.owner_fqn(),
                        identity.member(),
                    ),
                ));
                continue;
            };
            if selected.actual_to_formal.is_none()
                && (!selected.record.target.formals.is_empty() || selected.record.target.variadic)
            {
                pending_diagnostics.push((
                    (
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        Incompleteness::Content,
                    ),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn structured formals have no call mapping for {}.{}",
                        identity.owner_fqn(),
                        identity.member()
                    ),
                ));
                continue;
            }
            if selected.record.completeness != Completeness::Complete {
                pending_diagnostics.push((
                    (
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        Incompleteness::Content,
                    ),
                    brokk_bifrost_core::bounded_prose!(
                        "task spawn model is incomplete for {}.{}",
                        identity.owner_fqn(),
                        identity.member(),
                    ),
                ));
                continue;
            }

            let mut found_task_spawn = false;
            for effect in &selected.record.concurrency_effects {
                let CompiledConcurrencyEffect::TaskSpawn { callable, .. } = effect else {
                    continue;
                };
                found_task_spawn = true;
                assert!(
                    callable.path().is_none(),
                    "validated task-spawn endpoints cannot contain transfer projections"
                );
                let callable = super::locks::resolve_modeled_summary_input(
                    &procedure.handle,
                    site,
                    selected.record.target.has_receiver,
                    callable,
                    selected.actual_to_formal.as_deref(),
                )
                .map(|(value, _)| value);
                let Some(callable) = callable else {
                    pending_diagnostics.push((
                        (CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content),
                        brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                            format_args!("task spawn model input is not bound at {}.{} (receiver={has_receiver}, parameter_count={parameter_count}): {effect:#?}", identity.owner_fqn(), identity.member()),
                            format_args!("task spawn model input is not bound; effect_kind=TaskSpawn; omitted_source_context_items=1"),
                            std::iter::once(effect),
                        ),
                    ));
                    continue;
                };
                spawns.push(ModeledTaskSpawn {
                    call: call.clone(),
                    callable,
                });
            }
            if !found_task_spawn {
                pending_diagnostics.push((
                    (
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        Incompleteness::Content,
                    ),
                    brokk_bifrost_core::bounded_prose!(
                        "exact model has no TaskSpawn effect for {}.{}",
                        identity.owner_fqn(),
                        identity.member(),
                    ),
                ));
            }
        }
        for (code, message) in pending_diagnostics {
            self.push_diagnostic_with_cause(
                code,
                CodeQueryDiagnosticImpact::Incomplete,
                &procedure.file,
                &message,
            );
        }
        spawns
    }

    pub(super) fn callback_invocation_edges(
        &mut self,
        caller: &SemanticProcedureValue,
        max_outputs: usize,
    ) -> Vec<SemanticProcedureCallEdge> {
        enum Creation {
            Unresolved,
            Body {
                target_id: ProcedureId,
                quality: SemanticQueryQuality,
            },
            Conflict,
        }

        let mut encounter_order = Vec::new();
        let caller_semantics = caller.handle.semantics();
        let mut creations = HashMap::default();
        for point in caller_semantics.points() {
            for event in &point.events {
                let SemanticEffect::CallableCreation { result, callable } = &event.effect else {
                    continue;
                };
                let value = caller
                    .handle
                    .value_handle(*result)
                    .expect("validated callable creation result resolves");
                let identity = DurableObjectIdentity::Value(
                    crate::analyzer::semantic::DurableValueIdentity::of(&value)
                        .expect("callable creation result has a durable identity"),
                );
                let environment_identity = callable.environment.map(|environment_id| {
                    let environment = caller
                        .handle
                        .allocation_handle(environment_id)
                        .expect("validated callable creation environment resolves");
                    crate::analyzer::semantic::AbstractObjectIdentity::Allocation(environment)
                        .durable_identity()
                        .expect("callable creation environment has a durable identity")
                });
                let candidate = match &callable.targets {
                    CallableTargetResolution::Proven(CallableTarget::Local(id)) => {
                        encounter_order.push(*id);
                        Some(*id)
                    }
                    _ => None,
                };
                let creation_evidence = caller_semantics
                    .evidence_row(event.evidence)
                    .expect("validated callable creation evidence resolves");
                let target_evidence = caller_semantics
                    .evidence_row(callable.target_evidence)
                    .expect("validated callable target evidence resolves");
                let quality = caller
                    .quality
                    .combine(&quality_for_oracle_evidence(
                        &creation_evidence.proof,
                        &creation_evidence.completeness,
                    ))
                    .combine(&quality_for_oracle_evidence(
                        &target_evidence.proof,
                        &target_evidence.completeness,
                    ));
                // Cleanup copies may share a value but have separate environments.
                // Conversely, local functions may share an environment locator.
                for key in std::iter::once(identity).chain(environment_identity) {
                    creations
                        .entry(key)
                        .and_modify(|existing| match (candidate, &mut *existing) {
                            (None, Creation::Unresolved) => {}
                            (
                                Some(id),
                                Creation::Body {
                                    target_id,
                                    quality: previous,
                                },
                            ) if id == *target_id => {
                                *previous = previous.combine(&quality);
                            }
                            _ => *existing = Creation::Conflict,
                        })
                        .or_insert_with(|| match candidate {
                            Some(target_id) => Creation::Body {
                                target_id,
                                quality: quality.clone(),
                            },
                            None => Creation::Unresolved,
                        });
                }
            }
        }
        if max_outputs == 0
            || creations
                .values()
                .all(|entry| matches!(entry, Creation::Unresolved))
        {
            return Vec::new();
        }

        // Select each surviving body once, in event order so budget consumption
        // and diagnostics are independent of hash iteration order.
        let mut needed = creations
            .values()
            .filter_map(|entry| match entry {
                Creation::Body { target_id, .. } => Some(*target_id),
                _ => None,
            })
            .collect::<HashSet<_>>();
        let mut bodies = HashMap::default();
        for id in encounter_order {
            if needed.remove(&id)
                && let Some(handle) = caller.handle.artifact().procedure_handle(id)
                && let Some(target) = self.select_procedure(&caller.file, handle)
            {
                bodies.insert(id, target);
            }
        }
        let mut reported_conflict = false;

        let oracle = crate::analyzer::semantic::WorkspaceSemanticOracle::with_semantic_model_input_and_dispatch_hints(
            self.workspace,
            self.semantic_model_input.clone(),
            DispatchHints::empty(),
        );
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        let mut edges = Vec::new();
        let mut edge_keys = HashSet::default();
        let mut pending_diagnostics = Vec::new();
        let mut dispatch_execution_dependent = false;
        let mut dispatch_budget_exhausted = false;
        'caller_calls: for call_row in caller_semantics.call_sites() {
            if edges.len() >= max_outputs {
                break;
            }
            let call = caller
                .handle
                .call_site_handle(call_row.id)
                .expect("validated caller call site resolves");
            let dispatch_outcome = match oracle.resolve_call(&call, &mut request) {
                Ok(outcome) => outcome,
                Err(error) => {
                    dispatch_execution_dependent = true;
                    pending_diagnostics.push((
                        (
                            CodeQueryDiagnosticCode::SemanticProviderFailed,
                            Incompleteness::Operational(
                                brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                            ),
                        ),
                        format!("callback dispatch resolution failed: {error}"),
                    ));
                    continue;
                }
            };
            let Some(dispatch) = dispatch_outcome.available_value() else {
                if !dispatch_outcome.is_complete() {
                    let cause = dispatch_outcome_cause(&dispatch_outcome, None, false);
                    dispatch_execution_dependent |= cause.is_some();
                    dispatch_budget_exhausted |= cause == Some(DerivationExecutionCause::Budget);
                    pending_diagnostics.push((
                        (
                            cause.map_or(
                                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                                dispatch_execution_diagnostic_code,
                            ),
                            cause.map_or(Incompleteness::Content, Incompleteness::Operational),
                        ),
                        "callback dispatch resolution produced no available target set".to_owned(),
                    ));
                }
                continue;
            };
            let dispatch_cause = dispatch_outcome_cause(
                &dispatch_outcome,
                dispatch.boundaries().iter().filter_map(|boundary| boundary.partial_cause.and_then(crate::analyzer::semantic::DispatchBoundaryPartialCause::execution_cause)).min(),
                dispatch.coverage() == crate::analyzer::semantic::CandidateCoverage::Truncated,
            );
            if let Some(cause) = dispatch_cause {
                dispatch_execution_dependent = true;
                dispatch_budget_exhausted |= cause == DerivationExecutionCause::Budget;
            }
            let dispatch_quality =
                quality_from_oracle_outcome(&dispatch_outcome, "callback dispatch resolution");
            if dispatch_cause.is_some()
                || !dispatch.coverage().is_exhaustive()
                || !dispatch.boundaries().is_empty()
            {
                pending_diagnostics.push((
                    (
                        dispatch_cause.map_or(CodeQueryDiagnosticCode::SemanticAnalysisPartial, dispatch_execution_diagnostic_code),
                        dispatch_cause.map_or(Incompleteness::Content, Incompleteness::Operational),
                    ),
                    brokk_bifrost_core::bounded_output::bounded_diagnostic_items(
                        format_args!(
                            "callback dispatch has open target coverage: coverage={}, boundaries={:?}",
                            dispatch.coverage().label(),
                            dispatch.boundaries()
                        ),
                        format_args!(
                            "callback dispatch has open target coverage: coverage={}",
                            dispatch.coverage().label()
                        ),
                        dispatch.boundaries().iter(),
                    ).into_string(),
                ));
            }
            let dispatch_candidates = dispatch.candidates().to_vec();
            for candidate in &dispatch_candidates {
                if !matches!(candidate.proof(), ProofStatus::Proven) {
                    pending_diagnostics.push((
                        (
                            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            Incompleteness::Content,
                        ),
                        "callback callee body has no proven dispatch candidate".to_owned(),
                    ));
                    continue;
                }
                // A resolved body with no calls cannot invoke a callback formal.
                // In particular, storing a closure argument alone must not
                // manufacture an execution edge or an incomplete-result warning.
                if candidate.target().semantics().call_sites().is_empty() {
                    continue;
                }
                let empty_context = OracleCallContext::empty();
                let relations_outcome = match oracle.procedure_relations(
                    candidate.target(),
                    &empty_context,
                    &mut request,
                ) {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        pending_diagnostics.push((
                            (
                                CodeQueryDiagnosticCode::SemanticProviderFailed,
                                Incompleteness::Operational(
                                    brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                ),
                            ),
                            format!("callback body value-flow query failed: {error}"),
                        ));
                        continue;
                    }
                };
                let Some(relations) = relations_outcome.available_value() else {
                    pending_diagnostics.push((
                        Self::partial_outcome_code(&relations_outcome),
                        "callback callee body has no available value-flow snapshot".to_owned(),
                    ));
                    continue;
                };
                let relation_quality =
                    quality_from_oracle_outcome(&relations_outcome, "callback body value flow");
                if !relations.coverage().is_exhaustive() {
                    pending_diagnostics.push((
                        (
                            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            if relations.coverage()
                                == crate::analyzer::semantic::CandidateCoverage::Truncated
                            {
                                Incompleteness::Operational(DerivationExecutionCause::Budget)
                            } else {
                                Incompleteness::Content
                            },
                        ),
                        format!(
                            "callback body value-flow coverage is {}",
                            relations.coverage().label()
                        ),
                    ));
                }
                let invoked_formals = callback_invoked_formals(candidate.target(), relations);
                if invoked_formals.is_empty() {
                    continue;
                }
                let bindings_outcome =
                    match oracle.call_bindings(&call, candidate, &empty_context, &mut request) {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            pending_diagnostics.push((
                                (
                                    CodeQueryDiagnosticCode::SemanticProviderFailed,
                                    Incompleteness::Operational(
                                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                    ),
                                ),
                                format!("callback call-binding query failed: {error}"),
                            ));
                            continue;
                        }
                    };
                let Some(bindings) = bindings_outcome.available_value() else {
                    pending_diagnostics.push((
                        Self::partial_outcome_code(&bindings_outcome),
                        "callback call binding produced no available argument mapping".to_owned(),
                    ));
                    continue;
                };
                let bindings_quality =
                    quality_from_oracle_outcome(&bindings_outcome, "callback call bindings");
                if !bindings.coverage().is_exhaustive() {
                    pending_diagnostics.push((
                        (
                            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            if bindings.coverage()
                                == crate::analyzer::semantic::CandidateCoverage::Truncated
                            {
                                Incompleteness::Operational(DerivationExecutionCause::Budget)
                            } else {
                                Incompleteness::Content
                            },
                        ),
                        format!(
                            "callback call-binding coverage is {}",
                            bindings.coverage().label()
                        ),
                    ));
                }
                let mut mappings = Vec::new();
                for binding in bindings.bindings() {
                    let CallBinding::ArgumentGroup(group) = binding else {
                        continue;
                    };
                    for mapping in group.mappings() {
                        let ProcedurePortKind::Parameter { ordinal } =
                            mapping.value().formal().kind()
                        else {
                            continue;
                        };
                        if invoked_formals
                            .iter()
                            .any(|(_, invoked, _)| *invoked == ordinal)
                            && matches!(mapping.proof(), ProofStatus::Proven)
                        {
                            mappings.push((ordinal, group.coverage(), mapping.clone()));
                        }
                    }
                }
                if mappings.is_empty() {
                    continue;
                }
                for (invoked_call, formal_ordinal, invoke_quality) in &invoked_formals {
                    let Some(invoked_row) = invoked_call
                        .procedure()
                        .semantics()
                        .call_site(invoked_call.id())
                    else {
                        continue;
                    };
                    let Some(invoked_point) =
                        invoked_call.procedure().point_handle(invoked_row.point)
                    else {
                        continue;
                    };
                    let invocation_context =
                        OracleCallContext::bounded(vec![call.clone()], OracleLimits::default());
                    let invocation_durable_context = DurableCallContext::of(&invocation_context)
                        .expect("callback call context has a durable identity");
                    let invoked_value = invoked_call
                        .procedure()
                        .value_handle(invoked_row.callee)
                        .expect("validated indirect invocation callee resolves");
                    let invoked_observation = ValueAtPoint::new(
                        invoked_value,
                        invoked_point,
                        ObservationPhase::BeforeEffects,
                        invocation_context,
                    )
                    .expect("callback invocation value and point share one procedure");
                    let invoked_objects_outcome =
                        match oracle.pointees(&invoked_observation, &mut request) {
                            Ok(outcome) => outcome,
                            Err(error) => {
                                pending_diagnostics.push((
                                    (
                                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                                        Incompleteness::Operational(
                                            brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                        ),
                                    ),
                                    format!("callback invocation points-to query failed: {error}"),
                                ));
                                continue;
                            }
                        };
                    let Some(invoked_objects) = invoked_objects_outcome.available_value() else {
                        pending_diagnostics.push((
                            Self::partial_outcome_code(&invoked_objects_outcome),
                            "callback invocation points-to query produced no candidate set"
                                .to_owned(),
                        ));
                        continue;
                    };
                    let invoked_candidates = invoked_objects
                        .objects()
                        .candidates()
                        .iter()
                        .filter(|object| matches!(object.proof(), ProofStatus::Proven))
                        .filter_map(|object| {
                            object
                                .value()
                                .identity()
                                .durable_identity()
                                .ok()
                                .map(|identity| {
                                    (
                                        identity,
                                        object.proof().clone(),
                                        object.completeness().clone(),
                                    )
                                })
                        })
                        .collect::<Vec<_>>();
                    for (_ordinal, group_coverage, mapping) in mappings
                        .iter()
                        .filter(|(ordinal, _, _)| ordinal == formal_ordinal)
                    {
                        let actual_point = caller
                            .handle
                            .point_handle(call_row.point)
                            .expect("validated callback caller point resolves");
                        let actual_value = mapping.value().actual().value().clone();
                        let actual_observation = ValueAtPoint::new(
                            actual_value,
                            actual_point,
                            ObservationPhase::BeforeEffects,
                            OracleCallContext::empty(),
                        )
                        .expect("callback actual and caller point share one procedure");
                        let actual_objects_outcome =
                            match oracle.pointees(&actual_observation, &mut request) {
                                Ok(outcome) => outcome,
                                Err(error) => {
                                    pending_diagnostics.push((
                                    (
                                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                                        Incompleteness::Operational(
                                            brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                                        ),
                                    ),
                                    format!("callback actual points-to query failed: {error}"),
                                ));
                                    continue;
                                }
                            };
                        let Some(actual_objects) = actual_objects_outcome.available_value() else {
                            pending_diagnostics.push((
                                Self::partial_outcome_code(&actual_objects_outcome),
                                "callback actual points-to query produced no candidate set"
                                    .to_owned(),
                            ));
                            continue;
                        };
                        for actual_object in actual_objects.objects().candidates() {
                            if !matches!(actual_object.proof(), ProofStatus::Proven) {
                                continue;
                            }
                            let Ok(actual_identity) =
                                actual_object.value().identity().durable_identity()
                            else {
                                continue;
                            };
                            let Some(creation) = creations.get(&actual_identity) else {
                                continue;
                            };
                            for (invoked_identity, invoked_proof, invoked_completeness) in
                                &invoked_candidates
                            {
                                // Incoming substitution rehomes the object in the callee;
                                // match its exact caller context and durable base identity.
                                let DurableObjectIdentity::CallSubstitution { context, base } =
                                    invoked_identity
                                else {
                                    continue;
                                };
                                if context != &invocation_durable_context
                                    || base.as_ref() != &actual_identity
                                {
                                    continue;
                                }
                                let (target, creation_quality) = match creation {
                                    Creation::Body { target_id, quality } => {
                                        let Some(target) = bodies.get(target_id) else {
                                            continue;
                                        };
                                        (target, quality)
                                    }
                                    Creation::Unresolved => continue,
                                    Creation::Conflict => {
                                        if !reported_conflict {
                                            pending_diagnostics.push((
                                                (CodeQueryDiagnosticCode::SemanticAnalysisPartial, Incompleteness::Content),
                                                "callback creation events disagree on the invoked target".to_owned(),
                                            ));
                                            reported_conflict = true;
                                        }
                                        continue;
                                    }
                                };
                                let mut quality = caller
                                    .quality
                                    .combine(&dispatch_quality)
                                    .combine(&quality_for_oracle_evidence(
                                        candidate.proof(),
                                        candidate.completeness(),
                                    ))
                                    .combine(&relation_quality)
                                    .combine(invoke_quality)
                                    .combine(&bindings_quality)
                                    .combine(&quality_for_oracle_evidence(
                                        mapping.proof(),
                                        mapping.completeness(),
                                    ))
                                    .combine(&quality_for_oracle_evidence(
                                        invoked_proof,
                                        invoked_completeness,
                                    ))
                                    .combine(&quality_for_oracle_evidence(
                                        actual_object.proof(),
                                        actual_object.completeness(),
                                    ))
                                    .combine(creation_quality);
                                quality = quality.combine(&quality_from_oracle_outcome(
                                    &invoked_objects_outcome,
                                    "callback invocation points-to query",
                                ));
                                quality = quality.combine(&quality_from_oracle_outcome(
                                    &actual_objects_outcome,
                                    "callback actual points-to query",
                                ));
                                if !group_coverage.is_exhaustive() {
                                    quality = quality.combine(&SemanticQueryQuality::partial(
                                        "callback argument group has open coverage",
                                    ));
                                }
                                let target = target.clone();
                                if !edge_keys.insert((call.clone(), target.clone())) {
                                    continue;
                                }
                                let target_value = SemanticProcedureValue {
                                    handle: target,
                                    file: caller.file.clone(),
                                    source: caller.source.clone(),
                                    quality: caller.quality.combine(&quality),
                                };
                                let edge = SemanticProcedureCallEdge {
                                    call: call.clone(),
                                    target: target_value,
                                    proof: proof_from_query_quality(&quality),
                                    completeness: completeness_from_query_quality(&quality),
                                    callback_invocation: true,
                                };
                                assert_eq!(
                                    edge.call, call,
                                    "callback edge retains its exact call site"
                                );
                                assert_eq!(
                                    edge.proof.label(),
                                    proof_from_query_quality(&quality).label(),
                                    "callback edge retains substituted proof quality"
                                );
                                assert_eq!(
                                    edge.completeness.label(),
                                    completeness_from_query_quality(&quality).label(),
                                    "callback edge retains substituted completeness"
                                );
                                edges.push(edge);
                                if edges.len() >= max_outputs {
                                    break 'caller_calls;
                                }
                            }
                        }
                    }
                }
            }
        }
        drop(request);
        if dispatch_execution_dependent {
            // dual-write: self.reuse
            self.workspace.analyzer().mark_execution_dependent();
            self.reuse.join_in(EXECUTION_DEPENDENT);
        }
        self.budget_exhausted |= dispatch_budget_exhausted;
        for (code, message) in pending_diagnostics {
            self.push_diagnostic_with_cause(
                code,
                CodeQueryDiagnosticImpact::Incomplete,
                &caller.file,
                &message,
            );
        }
        edges
    }

    pub(super) fn typestate_witness_truncated(&mut self, count: usize) {
        if count > 0 {
            brokk_bifrost_core::profiling::note_with(|| {
                format!(
                    "policy.units unbounded origin={}:{} cause=budget:typestate_witness",
                    file!(),
                    line!()
                )
            });
            self.mark_execution_dependent();
        }
        self.typestate.witness_truncated(count);
    }

    pub(super) fn value_flow_endpoints(
        &mut self,
        procedure: &SemanticProcedureValue,
        plan_ref: &ValueFlowPlanRef,
        max_endpoints: usize,
    ) -> Vec<SemanticFlowEndpointValue> {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.value_flow.endpoints(
            self.workspace,
            self.workspace_generation,
            self.analysis_context,
            procedure,
            plan_ref,
            &mut self.budget,
            self.value_flow_limits,
            self.limits.max_materialized_files,
            max_endpoints,
            cancellation,
            self.semantic_model_input.clone(),
        )
    }

    pub(super) fn set_value_flow_witness_demand(&mut self, requested: bool) {
        self.value_flow.witness_requested = requested;
    }

    pub(super) fn value_flow_witnesses(
        &mut self,
        endpoint: &SemanticFlowEndpointValue,
        traversal: &WitnessTraversal,
    ) -> Vec<SemanticFlowWitnessValue> {
        self.value_flow
            .witnesses(self.workspace, endpoint, traversal, self.value_flow_limits)
    }

    pub(super) fn class_set_rows(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Vec<super::type_flow::ClassSetRowValue> {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.type_flow.class_sets(
            self.workspace,
            procedure,
            &mut self.budget,
            self.value_flow_limits,
            cancellation,
            self.semantic_model_input.clone(),
        )
    }

    pub(super) fn receiver_dispatch_assessment(
        &mut self,
        file: &ProjectFile,
        range: crate::analyzer::Range,
    ) -> super::type_flow::ReceiverDispatchAssessment {
        let Ok((artifact, _, _)) = self.materialize(file) else {
            return super::type_flow::ReceiverDispatchAssessment::NotApplicable;
        };
        let source_identity = artifact.key().revision().content();
        let procedures = self.procedure_of_source_range(file, range, source_identity);
        let [procedure] = procedures.as_slice() else {
            return super::type_flow::ReceiverDispatchAssessment::NotApplicable;
        };
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.type_flow
            .receiver_dispatch_assessment(super::type_flow::ReceiverDispatchQuery {
                workspace: self.workspace,
                procedure,
                file,
                range,
                semantic_budget: &mut self.budget,
                limits: self.value_flow_limits,
                cancellation,
                semantic_model_input: self.semantic_model_input.clone(),
            })
    }

    pub(super) fn python_iterator_return_sets(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Vec<crate::structural::search::type_flow::OwnedReceiverClassSet> {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.type_flow.python_iterator_return_sets(
            self.workspace,
            procedure,
            &mut self.budget,
            self.value_flow_limits,
            cancellation,
            self.semantic_model_input.clone(),
        )
    }

    pub(super) fn absent_member_findings(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Vec<super::type_flow::AbsentMemberFindingValue> {
        // A typed traversal may reach a Python procedure outside its seed
        // files. Check that actual target as well as the pre-enumeration scope.
        if crate::analyzer::common::language_for_file(procedure.file())
            == crate::analyzer::Language::Python
        {
            self.require_python_absent_member_declaration_surface(procedure.file());
        }
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.type_flow.absent_member_findings(
            self.workspace,
            procedure,
            &mut self.budget,
            self.value_flow_limits,
            cancellation,
            self.semantic_model_input.clone(),
        )
    }

    pub(super) fn absent_member_witnesses(
        &mut self,
        finding: &super::type_flow::AbsentMemberFindingValue,
        traversal: &WitnessTraversal,
    ) -> Vec<super::type_flow::AbsentMemberWitnessValue> {
        self.type_flow.absent_member_witnesses(
            self.workspace,
            finding,
            traversal,
            self.value_flow_limits,
        )
    }

    pub(super) fn taint_findings(
        &mut self,
        procedure: &SemanticProcedureValue,
        taint_ref: &TaintResultRef,
        max_findings: usize,
    ) -> Vec<SemanticTaintFindingValue> {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        self.taint.findings(
            self.workspace,
            self.workspace_generation,
            self.analysis_context,
            procedure,
            taint_ref,
            self.taint_limits,
            max_findings,
            cancellation,
        )
    }

    pub(super) fn rust_pointer_findings(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Vec<super::rust_pointer_safety::RustPointerFindingValue> {
        if crate::analyzer::common::language_for_file(procedure.file())
            != crate::analyzer::Language::Rust
        {
            return Vec::new();
        }
        let collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let discovery = super::rust_pointer_safety::discover_pointer_closure(
            self.workspace,
            &procedure.handle,
            self.semantic_model_input.clone(),
            collector,
            &mut self.budget,
            cancellation,
        );
        if !self.artifact_window_fits(procedure.file()) {
            return Vec::new();
        }
        let discovery = match discovery {
            Ok(discovery) => discovery,
            Err(error) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticProviderFailed,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    procedure.file(),
                    &format!("Rust pointer provenance failed: {error}"),
                );
                return Vec::new();
            }
        };
        let active_closure_bytes = discovery.retained_bytes();
        self.observe_transient_active_retained_bytes(active_closure_bytes);
        if !self.active_retained_bytes_fit(procedure.file(), active_closure_bytes) {
            return Vec::new();
        }
        // Keep transient closure memory independently charged while nested
        // materializations reconcile their own active retained allocations.
        struct ClosureMemory {
            reservation: MemoryReservation,
            live_bytes: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl Drop for ClosureMemory {
            fn drop(&mut self) {
                self.live_bytes.fetch_sub(
                    self.reservation.bytes(),
                    std::sync::atomic::Ordering::Relaxed,
                );
            }
        }
        let mut execution_closure_reservation = ClosureMemory {
            reservation: MemoryReservation::new(self.memory_budget.clone()),
            live_bytes: self.active_transient_bytes.clone(),
        };
        self.active_reservation.transfer_to(
            active_closure_bytes,
            &mut execution_closure_reservation.reservation,
        );
        self.active_transient_bytes
            .fetch_add(active_closure_bytes, std::sync::atomic::Ordering::Relaxed);
        let closure_reservation = if let Some(window) = self.artifact_window.as_ref() {
            match window.reserve_precharged_other_live_bytes(active_closure_bytes) {
                Ok(reservation) => Some(reservation),
                Err(_) => {
                    let _ = self.artifact_window_fits(procedure.file());
                    return Vec::new();
                }
            }
        } else {
            None
        };
        let compiled_guards = if discovery.has_root_snapshot() {
            let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
            match self
                .guard_bindings
                .as_ref()
                .map(|source| {
                    source.bindings_for_procedure(
                        self.workspace,
                        cancellation,
                        &discovery.selected_root,
                    )
                })
                .transpose()
            {
                Ok(guards) => guards,
                Err(error) => {
                    let incompleteness = if cancellation.is_cancelled() {
                        Incompleteness::Operational(
                            brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
                        )
                    } else {
                        Incompleteness::Operational(
                            brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                        )
                    };
                    self.push_diagnostic(
                        CodeQueryDiagnosticCode::SemanticProviderFailed,
                        incompleteness,
                        CodeQueryDiagnosticImpact::Incomplete,
                        procedure.file(),
                        &format!("Rust pointer guard binding failed: {error}"),
                    );
                    // Guard kills are optional. Preserve ordinary findings
                    // when their compiler fails, alongside the diagnostic.
                    None
                }
            }
        } else {
            None
        };
        if let Some(declines) = compiled_guards.as_ref().filter(|g| !g.declines.is_empty()) {
            let detail = declines
                .declines
                .iter()
                .map(|decline| format!("guard `{}` is undecided: {:?}", decline.id, decline.reason))
                .collect::<Vec<_>>()
                .join("; ");
            // A stop caused by cancellation or the budget is operational, as on
            // the taint surface; every other decline is a content gap.
            use crate::analyzer::semantic::partial_flow::guard_bindings::GuardBindingReason;
            let has = |reason: GuardBindingReason| {
                declines
                    .declines
                    .iter()
                    .any(|decline| decline.reason == reason)
            };
            let incompleteness = if has(GuardBindingReason::Cancelled) {
                Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled)
            } else if has(GuardBindingReason::BudgetExceeded) {
                Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget)
            } else if let Some(cause) =
                declines
                    .declines
                    .iter()
                    .find_map(|decline| match decline.reason {
                        GuardBindingReason::GuardSelectorOperational(cause) => Some(cause),
                        GuardBindingReason::IndexOverflow => Some(
                            brokk_bifrost_core::analyzer::derivation_cause::DerivationExecutionCause::Provider,
                        ),
                        _ => None,
                    })
            {
                Incompleteness::Operational(cause)
            } else if has(GuardBindingReason::GuardSelectorResultCap) {
                Incompleteness::ConfiguredCap
            } else {
                Incompleteness::Content
            };
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                incompleteness,
                CodeQueryDiagnosticImpact::Incomplete,
                procedure.file(),
                &detail,
            );
        }
        let max_source_bytes = self
            .limits
            .max_retained_bytes
            .saturating_sub(self.physical_retained_bytes());
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let solved = super::rust_pointer_safety::solve_pointer_closure(
            discovery,
            compiled_guards.as_ref(),
            &mut self.budget,
            self.value_flow_limits.solver_work,
            max_source_bytes,
            self.barrier_out_at_sinks,
            cancellation,
        );
        if !self.artifact_window_fits(procedure.file()) {
            return Vec::new();
        }
        match solved {
            Ok(findings) => {
                self.observe_transient_active_retained_bytes(findings.retained_source_bytes);
                if !self.active_retained_bytes_fit(procedure.file(), findings.retained_source_bytes)
                {
                    return Vec::new();
                }
                drop(closure_reservation);
                drop(execution_closure_reservation);
                if findings.retained_source_bytes > 0
                    && let Some(window) = self.artifact_window.as_ref()
                {
                    match window.reserve_precharged_other_live_bytes(findings.retained_source_bytes)
                    {
                        Ok(reservation) => reservation.retain_exact(findings.retained_source_bytes),
                        Err(_) => {
                            let _ = self.artifact_window_fits(procedure.file());
                            return Vec::new();
                        }
                    }
                }
                self.record_active_retained_bytes(findings.retained_source_bytes);
                if !findings.complete {
                    if findings.incompleteness.execution_cause().is_some() {
                        self.mark_execution_dependent();
                    }
                    self.push_diagnostic(
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        findings.incompleteness,
                        CodeQueryDiagnosticImpact::Incomplete,
                        procedure.file(),
                        &super::rust_pointer_safety::incomplete_diagnostic_message(
                            &findings.reasons,
                        ),
                    );
                }
                findings.rows
            }
            Err(error) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticProviderFailed,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    procedure.file(),
                    &format!("Rust pointer provenance failed: {error}"),
                );
                Vec::new()
            }
        }
    }

    /// The property-reaching relation of one exact procedure, through the
    /// single acquisition path flow-state derivation also uses. The query's
    /// semantic budget pays for the value-flow snapshot, and the query's
    /// cancellation stops it.
    pub(super) fn property_reaching_of(
        &mut self,
        procedure: &ProcedureHandle,
    ) -> Result<
        crate::analyzer::semantic::PropertyReachingResult,
        brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason,
    > {
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let request = brokk_bifrost_flow_lib::flow_state::FlowStateRequest::new(
            cancellation,
            brokk_bifrost_flow_lib::flow_state::FlowStateRequestMemos::new(
                self.workspace.retention_budget(),
            ),
            brokk_bifrost_analysis::analyzer::semantic_model::SemanticModelInput::ModelFree,
        );
        let (result, reuse) = brokk_bifrost_flow_lib::flow_state::property_reaching_for_procedure(
            self.workspace,
            procedure,
            &request,
            &mut self.budget,
        );
        self.join_reuse(reuse);
        result
    }

    pub(super) fn report_no_enclosing_procedure(
        &mut self,
        file: &ProjectFile,
        file_local_completeness: bool,
    ) {
        self.record_diagnostic(
            (
                CodeQueryDiagnosticCode::NoEnclosingProcedure,
                Incompleteness::Content,
            ),
            CodeQueryDiagnosticImpact::Advisory,
            file,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed(
                "no source-backed executable procedure encloses the query input",
            ),
            Vec::new(),
            SemanticDiagnosticScope::File {
                withholds_file_only: file_local_completeness,
            },
        );
    }

    fn finish_procedure_lookup(
        &mut self,
        file: &ProjectFile,
        source: SemanticSourceSnapshot,
        candidates: Vec<ProcedureHandle>,
        quality: SemanticQueryQuality,
        file_local_completeness: bool,
    ) -> Vec<SemanticProcedureValue> {
        let (candidates, quality) =
            self.rank_procedure_lookup(file, candidates, quality, file_local_completeness);
        candidates
            .into_iter()
            .filter_map(|handle| self.select_procedure(file, handle))
            .map(|handle| SemanticProcedureValue {
                handle,
                file: file.clone(),
                source: source.clone(),
                quality: quality.clone(),
            })
            .collect()
    }

    fn rank_procedure_lookup(
        &mut self,
        file: &ProjectFile,
        mut candidates: Vec<ProcedureHandle>,
        mut quality: SemanticQueryQuality,
        file_local_completeness: bool,
    ) -> (Vec<ProcedureHandle>, SemanticQueryQuality) {
        let procedure_span = |candidate: &ProcedureHandle| {
            candidate
                .semantics()
                .source_mappings()
                .iter()
                .find(|mapping| {
                    mapping.kind == SourceMappingKind::Exact
                        && mapping.locator.role() == SemanticRole::SourceMapping
                })
                .map(|mapping| mapping.locator.anchor().span())
                .unwrap_or_else(|| candidate.semantics().locator().anchor().span())
        };
        let smallest_span = candidates
            .iter()
            .map(|candidate| {
                let span = procedure_span(candidate);
                span.end_byte().saturating_sub(span.start_byte())
            })
            .min();
        if let Some(smallest_span) = smallest_span {
            candidates.retain(|candidate| {
                let span = procedure_span(candidate);
                span.end_byte().saturating_sub(span.start_byte()) == smallest_span
            });
        }
        if candidates.len() > 1 {
            let before_nesting = candidates.clone();
            candidates.retain(|candidate| {
                !before_nesting.iter().any(|descendant| {
                    descendant.id() != candidate.id()
                        && procedure_span(descendant) == procedure_span(candidate)
                        && (procedure_is_lexically_nested_in(descendant, candidate)
                            || procedure_is_owned_by_root_initializer(descendant, candidate))
                })
            });
        }
        if candidates.len() > 1 {
            let reason: Arc<str> = "multiple equally specific enclosing procedures".into();
            quality = quality.combine(&SemanticQueryQuality::unproven_partial(Arc::clone(&reason)));
            self.record_diagnostic(
                (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Content,
                ),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                brokk_bifrost_core::bounded_prose!("{reason}"),
                Vec::new(),
                SemanticDiagnosticScope::File {
                    withholds_file_only: file_local_completeness,
                },
            );
        } else if candidates.is_empty() && quality.is_complete() {
            self.report_no_enclosing_procedure(file, file_local_completeness);
        }
        (candidates, quality)
    }

    fn cfg_edges(
        &mut self,
        point: &SemanticProgramPointValue,
        successors: bool,
        max_outputs: usize,
    ) -> Vec<SemanticControlEdgeValue> {
        let quality = point.quality.combine(&self.capability_quality(
            &point.file,
            point.handle.procedure().artifact().as_ref(),
            &[
                SemanticCapability::ProgramPoints,
                SemanticCapability::NormalControlFlow,
                SemanticCapability::ExceptionalControlFlow,
                SemanticCapability::CleanupControlFlow,
            ],
        ));
        let procedure = point.handle.procedure();
        let semantics = procedure.semantics();
        if successors {
            self.collect_cfg_edges(
                point,
                quality,
                semantics.successor_edges(point.handle.id()),
                max_outputs,
            )
        } else {
            self.collect_cfg_edges(
                point,
                quality,
                semantics.predecessor_edges(point.handle.id()),
                max_outputs,
            )
        }
    }

    fn collect_cfg_edges<'edge>(
        &mut self,
        point: &SemanticProgramPointValue,
        quality: SemanticQueryQuality,
        edges: impl ExactSizeIterator<
            Item = (crate::analyzer::semantic::ControlEdgeId, &'edge ControlEdge),
        >,
        max_outputs: usize,
    ) -> Vec<SemanticControlEdgeValue> {
        let edge_count = edges.len();
        let admitted = edge_count.min(max_outputs);
        let mut output = Vec::with_capacity(admitted);
        let procedure = point.handle.procedure();
        for (id, _) in edges.take(admitted) {
            if self
                .cancellation
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::Cancelled,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    &point.file,
                    "control-edge traversal was cancelled",
                );
                break;
            }
            self.traversal_steps = self.traversal_steps.saturating_add(1);
            let Some(handle) = procedure.control_edge_handle(id) else {
                continue;
            };
            output.push(SemanticControlEdgeValue {
                handle,
                file: point.file.clone(),
                source: point.source.clone(),
                quality: quality.clone(),
            });
        }
        output
    }

    fn cfg_edge_endpoint(
        &mut self,
        edge: &SemanticControlEdgeValue,
        source: bool,
    ) -> Option<SemanticProgramPointValue> {
        let procedure = edge.handle.procedure();
        let quality = edge.quality.combine(&self.capability_quality(
            &edge.file,
            procedure.artifact().as_ref(),
            &[SemanticCapability::ProgramPoints],
        ));
        let edge_row = procedure
            .semantics()
            .control_edge(edge.handle.id())
            .expect("validated control-edge handle resolves in its procedure");
        let id = if source {
            edge_row.source_point
        } else {
            edge_row.target_point
        };
        procedure
            .point_handle(id)
            .map(|handle| SemanticProgramPointValue {
                handle,
                file: edge.file.clone(),
                source: edge.source.clone(),
                quality,
            })
    }

    fn physical_retained_bytes(&self) -> usize {
        let lease_bytes = self.artifact_window.as_ref().map_or_else(
            || self.artifact_leases.retained_bytes(),
            SemanticArtifactLeaseWindow::retained_bytes,
        );
        lease_bytes
            .saturating_add(self.active_retained_bytes)
            .saturating_add(
                self.active_transient_bytes
                    .load(std::sync::atomic::Ordering::Relaxed),
            )
            .saturating_add(if self.active_artifacts.is_empty() {
                0
            } else {
                self.artifact_leases.active_memory_bytes(
                    self.active_artifacts.values(),
                    self.artifact_window.as_ref(),
                )
            })
    }

    fn initial_artifact_leases_fit(&mut self, file: &ProjectFile) -> bool {
        let Some(error) = self.initial_artifact_lease_error else {
            return true;
        };
        self.budget_exhausted = true;
        self.push_lease_refusal(file, error);
        false
    }

    fn artifact_window_fits(&mut self, file: &ProjectFile) -> bool {
        let mut physical_retained_bytes = self.physical_retained_bytes();
        self.peak_retained_bytes = self.peak_retained_bytes.max(physical_retained_bytes);
        if let Some(error) = self
            .artifact_window
            .as_ref()
            .and_then(SemanticArtifactLeaseWindow::overflow)
        {
            self.evict_prepared_source_dispatch();
            self.budget_exhausted = true;
            self.push_lease_refusal(file, error);
            return false;
        }

        if physical_retained_bytes > self.limits.max_retained_bytes {
            self.evict_prepared_source_dispatch();
            physical_retained_bytes = self.physical_retained_bytes();
        }
        if physical_retained_bytes <= self.limits.max_retained_bytes {
            return true;
        }
        self.retained_capacity_refusals = self.retained_capacity_refusals.saturating_add(1);
        self.budget_exhausted = true;
        self.push_exhausted_diagnostic(
            file,
            "semantic retained-artifact byte budget exhausted",
            "semantic/retained_bytes",
            Some(CodeQueryExhaustedCharge {
                attempted: physical_retained_bytes,
                limit: self.limits.max_retained_bytes,
            }),
        );
        false
    }

    /// Admit a mandatory allocation. A miss marks the query incomplete and says
    /// why; use [`Self::try_active_retained_bytes_fit`] for an optimization.
    fn active_retained_bytes_fit(&mut self, file: &ProjectFile, bytes: usize) -> bool {
        match self.probe_active_retained_bytes(bytes) {
            Ok(()) => true,
            Err(ActiveRetainedMiss::RetainedLimit { retained }) => {
                self.retained_capacity_refusals = self.retained_capacity_refusals.saturating_add(1);
                self.budget_exhausted = true;
                self.push_exhausted_diagnostic(
                    file,
                    "semantic retained-artifact byte budget exhausted",
                    "semantic/retained_bytes",
                    Some(CodeQueryExhaustedCharge {
                        attempted: retained.saturating_add(bytes),
                        limit: self.limits.max_retained_bytes,
                    }),
                );
                false
            }
            Err(ActiveRetainedMiss::ExecutionMemory(error)) => {
                self.budget_exhausted = true;
                super::push_memory_budget_diagnostic(
                    &mut self.diagnostics,
                    error,
                    "semantic/retained_bytes",
                );
                false
            }
        }
    }

    /// Admit an optional allocation: the same checks and reservation as
    /// [`Self::active_retained_bytes_fit`], but a miss leaves the query
    /// complete and silent, because the caller has a non-refusing fallback.
    fn try_active_retained_bytes_fit(&mut self, bytes: usize) -> bool {
        self.probe_active_retained_bytes(bytes).is_ok()
    }

    /// Check the semantic retained limit and reserve execution memory for
    /// `bytes` beside the active retained bytes. A miss reports its cause and
    /// leaves the reservation at the active retained bytes; it records nothing.
    fn probe_active_retained_bytes(&mut self, bytes: usize) -> Result<(), ActiveRetainedMiss> {
        let mut retained = self.physical_retained_bytes();
        if bytes > self.limits.max_retained_bytes.saturating_sub(retained) {
            self.evict_prepared_source_dispatch();
            retained = self.physical_retained_bytes();
        }
        if bytes > self.limits.max_retained_bytes.saturating_sub(retained) {
            self.release_unrecorded_active_reservation();
            return Err(ActiveRetainedMiss::RetainedLimit { retained });
        }
        let additional = self
            .active_retained_bytes
            .saturating_add(bytes)
            .saturating_sub(self.active_reservation.bytes());
        if self.active_reservation.reserve(additional).is_err() {
            self.evict_prepared_source_dispatch();
            let additional = self
                .active_retained_bytes
                .saturating_add(bytes)
                .saturating_sub(self.active_reservation.bytes());
            if let Err(error) = self.active_reservation.reserve(additional) {
                self.release_unrecorded_active_reservation();
                return Err(ActiveRetainedMiss::ExecutionMemory(error));
            }
        }
        Ok(())
    }

    /// Try optional retention without displacing other files or invoking memory-pressure callbacks.
    fn probe_active_retained_bytes_without_eviction(
        &mut self,
        bytes: usize,
    ) -> Result<(), ActiveRetainedMiss> {
        let retained = self.physical_retained_bytes();
        if bytes > self.limits.max_retained_bytes.saturating_sub(retained) {
            return Err(ActiveRetainedMiss::RetainedLimit { retained });
        }
        let additional = self
            .active_retained_bytes
            .saturating_add(bytes)
            .saturating_sub(self.active_reservation.bytes());
        let mut optional = self
            .memory_budget
            .try_reserve_optional(additional)
            .map_err(ActiveRetainedMiss::ExecutionMemory)?;
        optional.take_into(&mut self.active_reservation);
        Ok(())
    }

    fn release_unrecorded_active_reservation(&mut self) {
        self.active_reservation.release(
            self.active_reservation
                .bytes()
                .saturating_sub(self.active_retained_bytes),
        );
    }

    fn reject_retained_bytes_error(
        &mut self,
        file: &ProjectFile,
        error: SemanticArtifactLeaseError,
    ) {
        debug_assert_eq!(
            error,
            SemanticArtifactLeaseError::RetainedBytesOverflow,
            "retained-byte invariant fallback only reports arithmetic overflow"
        );
        self.budget_exhausted = true;
        self.push_lease_refusal(file, error);
    }

    fn record_active_retained_bytes(&mut self, bytes: usize) {
        debug_assert!(
            self.active_reservation.bytes() >= self.active_retained_bytes.saturating_add(bytes)
        );
        self.active_retained_bytes = self.active_retained_bytes.saturating_add(bytes);
        self.active_reservation.release(
            self.active_reservation
                .bytes()
                .saturating_sub(self.active_retained_bytes),
        );
        self.observe_transient_active_retained_bytes(0);
    }

    fn observe_transient_active_retained_bytes(&mut self, bytes: usize) {
        self.peak_retained_bytes = self
            .peak_retained_bytes
            .max(self.physical_retained_bytes().saturating_add(bytes));
    }

    /// Admit a compact control-relation cache allocation against this query's
    /// existing retained pool: the 256 MiB floor was calibrated in #2523.
    /// Only retained products (the cached compact facts) are admitted against
    /// the pool; transient per-derivation structures, such as work queues and
    /// scratch workspaces, are not charged and die with the derivation.
    /// A family capacity refusal must not poison unrelated requested families.
    pub(super) fn admit_control_relation_bytes(
        &mut self,
        bytes: usize,
    ) -> Result<(), super::control_relations::ControlRelationCapacity> {
        // Control-relation products are optional caches like the prepared
        // dispatch syntax, so displace that syntax only when the allocation
        // does not fit beside it; evicting on every admission would reparse
        // the retained files once per procedure.
        let mut available_bytes = self
            .limits
            .max_retained_bytes
            .saturating_sub(self.physical_retained_bytes());
        if bytes > available_bytes {
            self.evict_prepared_source_dispatch();
            available_bytes = self
                .limits
                .max_retained_bytes
                .saturating_sub(self.physical_retained_bytes());
        }
        if bytes > available_bytes {
            return Err(super::control_relations::ControlRelationCapacity {
                requested_bytes: bytes,
                available_bytes,
            });
        }
        // A window may inherit a lease cap below the query's retained limit.
        // A window refusal is local to this allocation, like the retained
        // limit above: it latches nothing and reports through the caller's
        // capacity handling, so sibling families and events stay admissible.
        let window_charge = match &self.artifact_window {
            Some(window) => match window.try_reserve_precharged_other_live_bytes(bytes) {
                Ok(charge) => Some(charge),
                Err(_) => {
                    return Err(super::control_relations::ControlRelationCapacity {
                        requested_bytes: bytes,
                        available_bytes: 0,
                    });
                }
            },
            None => None,
        };
        let additional = self
            .active_retained_bytes
            .saturating_add(bytes)
            .saturating_sub(self.active_reservation.bytes());
        if let Err(error) = self.active_reservation.reserve(additional) {
            self.budget_exhausted = true;
            super::push_memory_budget_diagnostic(
                &mut self.diagnostics,
                error,
                "semantic/retained_bytes",
            );
            return Err(super::control_relations::ControlRelationCapacity {
                requested_bytes: bytes,
                available_bytes: 0,
            });
        }
        self.record_resident_bytes(window_charge, bytes);
        Ok(())
    }

    /// Admit an optional resident cache allocation. Cache insertions are
    /// opportunistic and leave existing caches alone, so this checks the
    /// semantic retained limit and reserves through
    /// [`ExecutionMemoryBudget::try_reserve_optional`] without evicting the
    /// prepared dispatch syntax or invoking any memory-pressure callback. A
    /// refusal keeps nothing reserved, sets no exhausted-budget flag and
    /// pushes no diagnostic, because the caller has a non-refusing fallback.
    pub(super) fn try_admit_optional_resident_bytes(&mut self, bytes: usize) -> bool {
        if bytes
            > self
                .limits
                .max_retained_bytes
                .saturating_sub(self.physical_retained_bytes())
        {
            return false;
        }
        // Check the window's non-latching headroom before taking anything: a
        // refusal here has nothing to release and latches no window failure.
        let window_charge = match &self.artifact_window {
            Some(window) => match window.try_reserve_precharged_other_live_bytes(bytes) {
                Ok(charge) => Some(charge),
                Err(_) => return false,
            },
            None => None,
        };
        let additional = self
            .active_retained_bytes
            .saturating_add(bytes)
            .saturating_sub(self.active_reservation.bytes());
        let Ok(mut optional) = self.memory_budget.try_reserve_optional(additional) else {
            return false;
        };
        optional.take_into(&mut self.active_reservation);
        self.record_resident_bytes(window_charge, bytes);
        true
    }

    /// Record an admitted resident allocation whose execution-memory
    /// reservation and window headroom (`window_charge`, when a window is
    /// open) are already held.
    fn record_resident_bytes(
        &mut self,
        window_charge: Option<SemanticArtifactLeaseLiveReservation>,
        bytes: usize,
    ) {
        if let Some(charge) = window_charge {
            charge.retain_exact(bytes);
        }
        self.record_active_retained_bytes(bytes);
    }

    #[cfg(test)]
    pub(super) fn window_overflow_latched_for_test(&self) -> bool {
        self.artifact_window
            .as_ref()
            .is_some_and(|window| window.overflow().is_some())
    }

    #[cfg(test)]
    pub(super) fn budget_exhausted_for_test(&self) -> bool {
        self.budget_exhausted
    }

    /// Open an artifact window whose inherited lease cap is `max_retained_bytes`,
    /// below the query's own retained limit.
    #[cfg(test)]
    pub(super) fn open_capped_artifact_window_for_test(&mut self, max_retained_bytes: usize) {
        self.artifact_leases = SemanticArtifactLeaseSet::new_with_memory_budget(
            max_retained_bytes,
            self.memory_budget.clone(),
        )
        .snapshot()
        .into_child();
        self.artifact_window = Some(self.artifact_leases.begin_precharged_window(0));
    }

    #[cfg(test)]
    pub(super) fn set_remaining_control_relation_bytes_for_test(&mut self, bytes: usize) {
        self.limits.max_retained_bytes = self.physical_retained_bytes() + bytes;
    }

    fn admit_active_retained_bytes(&mut self, file: &ProjectFile, bytes: usize) -> bool {
        if !self.active_retained_bytes_fit(file, bytes) {
            return false;
        }
        self.record_active_retained_bytes(bytes);
        true
    }

    fn current_resident_refusal_scope(
        &self,
    ) -> Arc<brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope> {
        brokk_bifrost_core::analyzer::carried_context::ResidentRefusalScope::current()
            .unwrap_or_else(|| self.resident_refusal_scope.clone())
    }

    fn refresh_resident_refusal(&mut self) {
        self.resident_refused = self.current_resident_refusal_scope().refused();
    }

    fn cached_materialization(&self, file: &ProjectFile) -> Option<&CachedSemanticMaterialization> {
        let record = self.cache.get(file)?;
        if record.resident_refused {
            self.current_resident_refusal_scope().record();
            if let Some(memory) = self.budget.execution_memory() {
                memory.mark_scoped_replay_peak_unproven();
            }
        }
        Some(&record.value)
    }

    fn cache_materialization(&mut self, file: ProjectFile, cached: CachedSemanticMaterialization) {
        let fallback = match &cached {
            CachedSemanticMaterialization::Outcome { outcome, .. } => outcome
                .available_value()
                .is_some_and(crate::analyzer::semantic::artifact_resident_refused),
            _ => false,
        };
        if fallback {
            self.current_resident_refusal_scope().record();
        }
        self.refresh_resident_refusal();
        // Resident pressure may have caused a lane-paid fallback before this stop.
        // Never publish that operational history as a reusable terminal answer.
        // The request-local record is still required for typed outcome lookups.
        let stopped = cached.refusal().is_some()
            || matches!(
                &cached,
                CachedSemanticMaterialization::Outcome {
                    outcome: SemanticOutcome::ExceededBudget { .. }
                        | SemanticOutcome::Cancelled { .. },
                    ..
                }
            );
        if self.resident_refused && (stopped || self.current_budget_exhausted()) {
            self.mark_execution_dependent();
        }
        self.cache.insert(
            file,
            CachedSemanticRecord {
                value: cached,
                resident_refused: fallback || (self.resident_refused && stopped),
            },
        );
    }

    fn retained_artifact_bytes_if_unleased(
        &mut self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
    ) -> Result<usize, SemanticArtifactLeaseError> {
        let identity = Arc::as_ptr(artifact) as usize;
        if self.active_artifacts.contains_key(&identity)
            || self.artifact_leases.contains_exact(artifact)
        {
            return Ok(0);
        }
        let held = self.artifact_leases.retain_active_memory(file, artifact)?;
        self.active_artifacts.insert(identity, held);
        Ok(0)
    }

    fn active_artifact_bytes_or_refuse(
        &mut self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        snapshot_bytes: Option<usize>,
    ) -> Result<usize, ArtifactUnavailable> {
        self.retained_artifact_bytes_if_unleased(file, artifact)
            .map_err(|error| {
                self.budget_exhausted = true;
                self.push_lease_refusal(file, error);
                self.capture_call_binding_refusal_need(file, artifact, snapshot_bytes);
                self.cache_materialization(
                    file.clone(),
                    CachedSemanticMaterialization::RetainedBudgetExhausted,
                );
                ArtifactUnavailable::BUDGET
            })
    }

    /// Capture the exact indexed source before a windowed provider
    /// call and reserve its physical headroom in the current file window. The
    /// same snapshot is used for post-provider key freshness, so opening a
    /// stable continuation never adds a second source read or a transient
    /// unaccounted source allocation.
    fn prepare_artifact_window_source(
        &mut self,
        file: &ProjectFile,
    ) -> Result<Option<SemanticSourceSnapshot>, Box<CachedSemanticMaterialization>> {
        if self.artifact_window_file.as_ref() != Some(file) {
            return Ok(None);
        }
        assert!(
            self.artifact_window.is_none(),
            "an uncached artifact-window materialization opens one file window"
        );
        let Some(source) = self.workspace.analyzer().indexed_source(file) else {
            let reason: Arc<str> =
                "semantic artifact source is unavailable for public range conversion".into();
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticProviderFailed,
                Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Provider),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                reason.as_ref(),
            );
            return Err(Box::new(CachedSemanticMaterialization::OperationalRefusal(
                ArtifactUnavailable::PROVIDER,
                reason,
            )));
        };
        let source = SemanticSourceSnapshot::new(source);
        if !self.admit_active_retained_bytes(file, source.retained_bytes()) {
            return Err(Box::new(
                CachedSemanticMaterialization::RetainedBudgetExhausted,
            ));
        }
        let other_live_bytes = self.active_retained_bytes;
        let window = self
            .artifact_leases
            .begin_precharged_window(other_live_bytes);
        self.artifact_window = Some(window);
        if !self.artifact_window_fits(file) {
            return Err(Box::new(
                CachedSemanticMaterialization::RetainedBudgetExhausted,
            ));
        }
        Ok(Some(source))
    }

    /// Select at the procedure boundary before minting any executable local ID.
    /// The workspace owner replays the complete admission receipt on every read.
    pub(super) fn select_procedure(
        &mut self,
        file: &ProjectFile,
        base: ProcedureHandle,
    ) -> Option<ProcedureHandle> {
        self.select_procedure_with_evidence(file, base)
            .ok()
            .map(|selected| selected.handle)
    }

    fn select_procedure_with_evidence(
        &mut self,
        file: &ProjectFile,
        base: ProcedureHandle,
    ) -> Result<crate::analyzer::semantic::service::SelectedProcedureHandle, Incompleteness> {
        self.select_procedure_using(file, base, WorkspaceAnalyzer::executable_procedure_handle)
    }

    pub(super) fn ownership_procedure(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Option<SemanticProcedureValue> {
        if procedure.handle.artifact().key().language().language() != Language::Rust {
            return Some(procedure.clone());
        }
        // Ownership selection captures/replays the standard-macro guard reads,
        // including on memo hits. Its service preserves executable alternates.
        let handle = self.select_ownership_procedure(procedure.file(), procedure.handle.clone())?;
        Some(SemanticProcedureValue {
            handle,
            ..procedure.clone()
        })
    }

    pub(super) fn select_ownership_procedure(
        &mut self,
        file: &ProjectFile,
        base: ProcedureHandle,
    ) -> Option<ProcedureHandle> {
        self.select_ownership_procedure_with(
            file,
            base,
            crate::analyzer::semantic::service::select_pointer_closure_ownership,
        )
    }

    pub(super) fn select_ownership_procedure_with(
        &mut self,
        file: &ProjectFile,
        base: ProcedureHandle,
        selector: impl FnOnce(
            &WorkspaceAnalyzer,
            &ProcedureHandle,
            &mut SemanticRequest<'_>,
        ) -> Result<
            crate::analyzer::semantic::SemanticOutcome<ProcedureHandle>,
            crate::analyzer::semantic::SemanticProviderError,
        >,
    ) -> Option<ProcedureHandle> {
        use crate::analyzer::semantic::SemanticOutcome;
        let omissions = crate::analyzer::AnalyzerQueryScope::capturing_read_incompleteness(
            self.workspace.analyzer(),
        );
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &collector {
            request = request.with_artifact_collector(collector);
        }
        let outcome = selector(self.workspace, &base, &mut request);
        drop(request);
        let captured_omissions = omissions.captured_read_incompleteness();
        let omission_cause =
            captured_omissions
                .iter()
                .fold(Incompleteness::Content, |acc, reason| {
                    reason
                        .execution_cause()
                        .map_or(acc, |cause| acc.combine(Incompleteness::Operational(cause)))
                });
        match outcome {
            Ok(SemanticOutcome::Complete { value: handle, .. }) => {
                if omission_cause.execution_cause().is_some() {
                    self.mark_execution_dependent();
                    self.push_diagnostic(
                        CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                        omission_cause,
                        CodeQueryDiagnosticImpact::Incomplete,
                        file,
                        "Rust ownership acquisition observed operational read incompleteness",
                    );
                }
                Some(handle)
            }
            Ok(SemanticOutcome::Unknown { partial, .. }) => {
                if omission_cause.execution_cause().is_some() {
                    self.mark_execution_dependent();
                }
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    omission_cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    "Rust ownership acquisition is unknown",
                );
                // Keep master's already-proven facts; only the requested refinement
                // is unknown. The typed omission prevents operational base-only answers
                // from being retained beyond this request.
                partial.or(Some(base))
            }
            Ok(SemanticOutcome::Cancelled { .. }) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::Cancelled,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    "procedure selection was cancelled",
                );
                None
            }
            Ok(SemanticOutcome::ExceededBudget { exceeded, .. }) => {
                self.exhaust_procedure_selection_budget(file, exceeded);
                None
            }
            Ok(_) => None,
            Err(crate::analyzer::semantic::SemanticProviderError::Memory(exceeded)) => {
                self.budget_exhausted = true;
                self.push_lease_refusal(file, SemanticArtifactLeaseError::Memory(exceeded));
                None
            }
            Err(error) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticProviderFailed,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &error.to_string(),
                );
                None
            }
        }
    }

    fn select_procedure_using(
        &mut self,
        file: &ProjectFile,
        base: ProcedureHandle,
        acquire: impl FnOnce(
            &WorkspaceAnalyzer,
            &ProcedureHandle,
            &mut SemanticRequest<'_>,
        ) -> Result<
            crate::analyzer::semantic::SemanticOutcome<
                crate::analyzer::semantic::service::SelectedProcedureHandle,
            >,
            crate::analyzer::semantic::SemanticProviderError,
        >,
    ) -> Result<crate::analyzer::semantic::service::SelectedProcedureHandle, Incompleteness> {
        use crate::analyzer::semantic::SemanticOutcome;
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        if let Some(collector) = &collector {
            request = request.with_artifact_collector(collector);
        }
        let (outcome, captured_cause) = crate::analyzer::i_analyzer::capture_read_execution_cause(
            self.workspace.analyzer(),
            || acquire(self.workspace, &base, &mut request),
        );
        drop(request);
        match outcome {
            Ok(SemanticOutcome::Complete {
                value: selected, ..
            }) => Ok(selected),
            Ok(SemanticOutcome::Cancelled { .. }) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::Cancelled,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    "procedure selection was cancelled",
                );
                Err(ArtifactUnavailable::CANCELLED.cause())
            }
            Ok(SemanticOutcome::ExceededBudget { exceeded, .. }) => {
                self.exhaust_procedure_selection_budget(file, exceeded);
                Err(ArtifactUnavailable::BUDGET.cause())
            }
            Ok(other) => Err(captured_cause.map_or_else(
                || ArtifactUnavailable::of_outcome(&other).cause(),
                Incompleteness::Operational,
            )),
            Err(crate::analyzer::semantic::SemanticProviderError::Memory(exceeded)) => {
                self.budget_exhausted = true;
                self.push_lease_refusal(file, SemanticArtifactLeaseError::Memory(exceeded));
                Err(ArtifactUnavailable::BUDGET.cause())
            }
            Err(error) => {
                self.push_diagnostic(
                    CodeQueryDiagnosticCode::SemanticProviderFailed,
                    Incompleteness::Operational(
                        brokk_bifrost_rql::DiagnosticExecutionCause::Provider,
                    ),
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    &error.to_string(),
                );
                Err(ArtifactUnavailable::PROVIDER.cause())
            }
        }
    }

    fn materialize(
        &mut self,
        file: &ProjectFile,
    ) -> Result<
        (
            Arc<SemanticArtifact>,
            SemanticSourceSnapshot,
            SemanticQueryQuality,
        ),
        ArtifactUnavailable,
    > {
        self.materialize_with_completeness(file, false)
    }

    /// Pin the first admitted source generation for this file window. Lock-query
    /// memos may reuse it only while all other admitted uses agree.
    pub(super) fn lock_admitted_generation(
        &mut self,
        file: &ProjectFile,
        identity: ContentIdentity,
    ) -> bool {
        let first = self
            .indexed_source_identities
            .read_mut(&memo_attribution(self.workspace.analyzer()), |identities| {
                *identities.entry(file.clone()).or_insert(Some(identity))
            });
        if first == Some(identity) {
            true
        } else {
            self.push_source_generation_changed(file);
            false
        }
    }

    /// The source and revision admitted by the same materialization path used
    /// for semantic procedures; no second independent source read is made.
    pub(super) fn lock_admitted_source(
        &mut self,
        file: &ProjectFile,
    ) -> Option<(Arc<str>, ContentIdentity)> {
        let (artifact, source, _) = self.materialize(file).ok()?;
        let identity = artifact.key().revision().content();
        self.lock_admitted_generation(file, identity)
            .then_some((source.source, identity))
    }

    fn materialize_with_completeness(
        &mut self,
        file: &ProjectFile,
        file_local_completeness: bool,
    ) -> Result<
        (
            Arc<SemanticArtifact>,
            SemanticSourceSnapshot,
            SemanticQueryQuality,
        ),
        ArtifactUnavailable,
    > {
        self.refresh_resident_refusal();
        if !self.initial_artifact_leases_fit(file) {
            self.cache_materialization(
                file.clone(),
                CachedSemanticMaterialization::RetainedBudgetExhausted,
            );
            return Err(ArtifactUnavailable::BUDGET);
        }
        if let Some(cached) = self.cached_materialization(file).cloned() {
            if let CachedSemanticMaterialization::Outcome { outcome, .. } = &cached
                && let Some(artifact) = outcome.available_value()
            {
                self.budget.observe_consumed_artifact(artifact);
            }
            self.cache_hits = self.cache_hits.saturating_add(1);
            return self.cached_value(file, cached, file_local_completeness);
        }
        // A new allocation must provide its own census; an unavailable or
        // overflowing artifact cannot inherit an earlier allocation's proof.
        self.file_admission_needs.remove(file);
        let already_admitted = self.admitted_files.contains(file);
        let admitted = match &self.receipt_execution {
            Some((_, execution)) => execution.admit_materialization(file),
            None => {
                already_admitted || self.admitted_files.len() < self.limits.max_materialized_files
            }
        };
        if !admitted {
            self.budget_exhausted = true;
            self.cache_materialization(
                file.clone(),
                CachedSemanticMaterialization::FileBudgetExhausted,
            );
            // A receipt-driven execution owns its own admission ledger, so the
            // file limit this state holds is not the one that refused.
            let charge = self
                .receipt_execution
                .is_none()
                .then_some(CodeQueryExhaustedCharge {
                    attempted: self.admitted_files.len().saturating_add(1),
                    limit: self.limits.max_materialized_files,
                });
            self.push_exhausted_diagnostic(
                file,
                "semantic materialization file budget exhausted",
                "semantic/files",
                charge,
            );
            return Err(ArtifactUnavailable::BUDGET);
        }

        self.admitted_files.insert(file.clone());
        self.attempts = self.attempts.saturating_add(1);
        let window_source = match self.prepare_artifact_window_source(file) {
            Ok(source) => source,
            Err(cached) => {
                let refusal = cached
                    .refusal()
                    .expect("window preparation refuses with a non-outcome entry");
                self.cache_materialization(file.clone(), *cached);
                return Err(refusal);
            }
        };
        let cancellation = self.cancellation.unwrap_or(&self.uncancelled);
        let resident_refusals = self.current_resident_refusal_scope();
        let mut request = SemanticRequest::new(&mut self.budget, cancellation);
        let artifact_collector = self
            .artifact_window
            .as_ref()
            .map(SemanticArtifactLeaseWindow::collector);
        if let Some(collector) = &artifact_collector {
            request = request.with_artifact_collector(collector);
        }
        // Re-acquisition after a release must read the request's pinned
        // semantic-model snapshot, not whatever is published now.
        let _models = self
            .workspace
            .analyzer()
            .active_query_semantic_model_overlay()
            .is_none()
            .then(|| {
                crate::analyzer::AnalyzerQueryScope::with_semantic_model_input(
                    self.workspace.analyzer(),
                    self.semantic_model_input.clone(),
                )
            });
        let _resident_refusals = resident_refusals.install();
        let outcome = self
            .workspace
            .materialize_program_semantics(file, &mut request);
        drop(request);
        drop(_models);
        // Keep fallback provenance and standalone need before admission so a
        // retained-byte refusal can be classified for this exact file.
        if outcome
            .as_ref()
            .ok()
            .and_then(|outcome| outcome.available_value())
            .is_some_and(crate::analyzer::semantic::artifact_resident_refused)
        {
            resident_refusals.record();
        }
        self.refresh_resident_refusal();
        // Without a file window, active admission retains the exact source
        // alongside the artifact. Reuse this snapshot for projection below.
        let standalone_source = if window_source.is_none()
            && outcome
                .as_ref()
                .ok()
                .and_then(|outcome| outcome.available_value())
                .is_some()
        {
            self.workspace
                .analyzer()
                .indexed_source(file)
                .map(SemanticSourceSnapshot::new)
        } else {
            None
        };
        let snapshot_bytes = if window_source.is_some() {
            Some(0)
        } else {
            standalone_source
                .as_ref()
                .map(SemanticSourceSnapshot::retained_bytes)
        };
        let artifact_window_fits = self.artifact_window_fits(file);
        match outcome {
            Ok(outcome) => {
                if let Some(artifact) = outcome.available_value() {
                    match self.pinned_artifact_keys.get(file) {
                        Some(pinned) if artifact.key() != pinned => {
                            if !self.artifact_leases.contains_exact(artifact) {
                                self.budget.release_artifact_allocation(artifact);
                            }
                            drop(outcome);
                            if let Some(window) = self.artifact_window.take() {
                                window.discard();
                            }
                            self.push_source_generation_changed(file);
                            return Err(ArtifactUnavailable::SNAPSHOT);
                        }
                        Some(_) => {}
                        None => {
                            self.pinned_artifact_keys
                                .insert(file.clone(), artifact.key().clone());
                        }
                    }
                }
                if !artifact_window_fits {
                    if let Some(artifact) = outcome.available_value() {
                        self.capture_call_binding_refusal_need(file, artifact, snapshot_bytes);
                    }
                    self.cache_materialization(
                        file.clone(),
                        CachedSemanticMaterialization::RetainedBudgetExhausted,
                    );
                    return Err(ArtifactUnavailable::BUDGET);
                }
                let complete = outcome.is_complete();
                let source = outcome.available_value().map(|artifact| {
                    match window_source.clone().or(standalone_source) {
                        Some(source) => self.exact_source_snapshot(file, artifact, source),
                        None => self.exact_source(file, artifact),
                    }
                });
                let (source, source_refusal) = match source {
                    Some(Ok(source)) => (Some(source), None),
                    Some(Err(refusal)) => (None, Some(refusal)),
                    None => (None, None),
                };
                if let (Some(artifact), Some(source)) = (outcome.available_value(), source.as_ref())
                {
                    if self.artifact_window.is_some() && !complete {
                        self.artifact_window
                            .take()
                            .expect("partial artifact retains its open file window")
                            .discard();
                    }
                    let identity = Arc::as_ptr(artifact) as usize;
                    let was_active = self.active_artifacts.contains_key(&identity);
                    let active_bytes = if window_source.is_some() {
                        if complete {
                            0
                        } else {
                            self.active_artifact_bytes_or_refuse(file, artifact, snapshot_bytes)?
                        }
                    } else {
                        self.active_artifact_bytes_or_refuse(file, artifact, snapshot_bytes)?
                            .saturating_add(source.retained_bytes())
                    };
                    if !self.admit_active_retained_bytes(file, active_bytes) {
                        self.capture_call_binding_refusal_need(file, artifact, snapshot_bytes);
                        if !was_active {
                            self.active_artifacts.remove(&identity);
                        }
                        self.cache_materialization(
                            file.clone(),
                            CachedSemanticMaterialization::RetainedBudgetExhausted,
                        );
                        return Err(ArtifactUnavailable::BUDGET);
                    }
                    self.materialized_files.insert(file.clone());
                } else if let Some(artifact) = outcome.available_value() {
                    if window_source.is_some() && !complete {
                        self.artifact_window
                            .take()
                            .expect("partial artifact retains its open file window")
                            .discard();
                    }
                    let identity = Arc::as_ptr(artifact) as usize;
                    let was_active = self.active_artifacts.contains_key(&identity);
                    let active_artifact_bytes =
                        self.active_artifact_bytes_or_refuse(file, artifact, snapshot_bytes)?;
                    if self.artifact_window.is_none()
                        && !self.admit_active_retained_bytes(file, active_artifact_bytes)
                    {
                        self.capture_call_binding_refusal_need(file, artifact, snapshot_bytes);
                        if !was_active {
                            self.active_artifacts.remove(&identity);
                        }
                        self.cache_materialization(
                            file.clone(),
                            CachedSemanticMaterialization::RetainedBudgetExhausted,
                        );
                        return Err(ArtifactUnavailable::BUDGET);
                    }
                }
                if let Some(artifact) = outcome.available_value() {
                    self.budget.observe_consumed_artifact(artifact);
                }
                let cached = CachedSemanticMaterialization::Outcome {
                    outcome,
                    source,
                    source_refusal,
                };
                self.cache_materialization(file.clone(), cached.clone());
                self.cached_value(file, cached, file_local_completeness)
            }
            Err(crate::analyzer::semantic::SemanticProviderError::Memory(exceeded)) => {
                self.budget_exhausted = true;
                self.push_lease_refusal(file, SemanticArtifactLeaseError::Memory(exceeded));
                self.cache_materialization(
                    file.clone(),
                    CachedSemanticMaterialization::RetainedBudgetExhausted,
                );
                Err(ArtifactUnavailable::BUDGET)
            }
            Err(error) => {
                if !artifact_window_fits {
                    self.cache_materialization(
                        file.clone(),
                        CachedSemanticMaterialization::RetainedBudgetExhausted,
                    );
                    return Err(ArtifactUnavailable::BUDGET);
                }
                let refusal = ArtifactUnavailable::from_provider_error(&error);
                let reason: Arc<str> = error.to_string().into();
                self.cache_materialization(
                    file.clone(),
                    CachedSemanticMaterialization::OperationalRefusal(refusal, Arc::clone(&reason)),
                );
                self.push_diagnostic(
                    refusal.code,
                    refusal.cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    reason.as_ref(),
                );
                Err(refusal)
            }
        }
    }

    /// Whether an artifact-independent pipeline step may bound its semantic
    /// retention in file windows without releasing an artifact already used by
    /// an earlier semantic row family.
    pub(super) fn can_start_artifact_windows(&self) -> bool {
        // A live seed row or a sibling operand that holds a procedure handle
        // pins its exact artifact allocation. Releasing a window would drop
        // that allocation and make the handle's pointer-equality check fail,
        // so a pinned request never starts one even when its cache is empty.
        self.pinned_downstream_row_holders == 0
            && self.cache.is_empty()
            && self
                .indexed_source_identities
                .read(&memo_attribution(self.workspace.analyzer()), |memo| {
                    memo.is_empty()
                })
            && self
                .source_call_indexes
                .read(&memo_attribution(self.workspace.analyzer()), |memo| {
                    memo.is_empty()
                })
            && self
                .prepared_source_dispatch
                .read(&memo_attribution(self.workspace.analyzer()), |memo| {
                    memo.is_empty()
                })
            && self.active_retained_bytes == 0
            && self.artifact_window.is_none()
            && self.artifact_window_file.is_none()
    }

    /// Designate the next result-contract file as the only semantic lease
    /// window that may open. Source capture stays lazy until a surviving row
    /// actually asks the provider to materialize this file.
    pub(super) fn start_artifact_window(&mut self, file: ProjectFile) {
        assert!(
            self.can_start_artifact_windows(),
            "result-contract file windows are sequential and artifact-independent"
        );
        if self.receipt_execution.is_none() && self.limits.rows_per_dimension.is_none() {
            self.budget.start_artifact_window(&file);
        }
        self.artifact_window_file = Some(file);
    }

    /// Finish one successful result-contract file window.
    ///
    /// The bounded collector stages nested workspace-oracle materializations
    /// as well as the window's source file. Receipt mode promotes that exact
    /// dependency set into its child; an ordinary query discards it here. A
    /// window that emits no usable contract row instead reaches
    /// [`Self::release_artifact_window`] and is also discarded.
    pub(super) fn retain_artifact_window_dependencies(&mut self) {
        self.evict_prepared_source_dispatch();
        let Some(window) = self.artifact_window.take() else {
            return;
        };
        if !self.promote_artifact_windows {
            window.discard();
            return;
        }
        let result = window.commit(&mut self.artifact_leases);
        if let Err(error) = result {
            self.budget_exhausted = true;
            let file = self
                .artifact_window_file
                .clone()
                .expect("an artifact window retains its designated file");
            self.push_diagnostic(
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
                CodeQueryDiagnosticImpact::Incomplete,
                &file,
                &error.to_string(),
            );
        }
    }

    /// Drop one artifact-independent step's completed file window while
    /// retaining cumulative request work, diagnostics, and the peak live byte
    /// charge. Callers must ensure no downstream native row or sibling operand
    /// owns a handle into these artifacts. Legacy provenance traces can still
    /// retain unpinned handles; they never seed semantic work and remain an
    /// existing exception to the resident meter.
    /// Bytes of guarded-paths residency currently reserved, for tests.
    #[cfg(test)]
    pub(super) fn guarded_paths_retained_bytes_for_test(&self) -> usize {
        self.guarded_paths_retained_bytes
    }

    #[cfg(test)]
    pub(super) fn artifact_window_open_for_test(&self) -> bool {
        self.artifact_window_file.is_some()
    }

    pub(super) fn release_artifact_window(&mut self) {
        debug_assert_eq!(
            self.pinned_downstream_row_holders, 0,
            "a window release must not drop an artifact a live row or sibling operand holds"
        );
        self.lock_memo.release_file_window();
        self.type_flow.release_file_window();
        self.typestate.release_file_window();
        self.value_flow.release_file_window();
        self.evict_prepared_source_dispatch();
        if let Some(window) = self.artifact_window.take() {
            window.discard();
        }
        self.cache.clear();
        self.budget
            .release_unleased_artifacts(&self.artifact_leases);
        self.budget.release_artifact_window();
        self.indexed_source_identities = CaptureScopedMemo::default();
        self.source_call_indexes = CaptureScopedMemo::default();
        self.rust_dispatch_topology_coverage = CaptureScopedMemo::default();
        // The file's contract-case identity table dies with its window; its
        // charge is dropped by the reset below.
        self.contract_case_identities = None;
        // Guarded-paths residency outlives the window: keep its share of the
        // reservation. Releasing everything and re-reserving could fail on a
        // shared budget.
        self.active_artifacts.clear();
        self.active_retained_bytes = self.guarded_paths_retained_bytes;
        self.active_reservation.release(
            self.active_reservation
                .bytes()
                .checked_sub(self.guarded_paths_retained_bytes)
                .expect("the reservation covers the guarded-paths residency"),
        );
        self.artifact_window_file = None;
        debug_assert_eq!(
            self.physical_retained_bytes(),
            self.artifact_leases.retained_bytes() + self.guarded_paths_retained_bytes,
            "releasing a window retains only parent-pinned and promoted dependencies"
        );
    }

    #[cfg(test)]
    fn contract_case_identity_bytes(&self) -> usize {
        self.contract_case_identities
            .as_ref()
            .map_or(0, |slot| slot.bytes)
    }

    /// The retained identity table when it was built for `file`.
    pub(super) fn contract_case_identities_for(
        &self,
        file: &ProjectFile,
    ) -> Option<std::rc::Rc<super::guarded_paths::identities::FileIdentities>> {
        self.contract_case_identities
            .as_ref()
            .filter(|slot| slot.file == *file)
            .map(|slot| std::rc::Rc::clone(&slot.identities))
    }

    /// End the current file's identity admission: drop the table and refund
    /// its charge. Rows hold no reference to it, so nothing answers from a
    /// released table; a revisited file rebuilds it.
    pub(super) fn release_contract_case_identities(&mut self) {
        let Some(slot) = self.contract_case_identities.take() else {
            return;
        };
        self.active_retained_bytes = self
            .active_retained_bytes
            .checked_sub(slot.bytes)
            .expect("contract-case identity charge exists");
        if let Some(window) = &self.artifact_window {
            window.release_other_live_bytes(slot.bytes);
        }
    }

    /// Replace the retained table with `identities` for `file`, charging it
    /// against the control-relation pool. The previous file's table is
    /// released first, so a single file's table is the most that is charged.
    pub(super) fn retain_contract_case_identities(
        &mut self,
        file: ProjectFile,
        identities: super::guarded_paths::identities::FileIdentities,
    ) -> Result<
        std::rc::Rc<super::guarded_paths::identities::FileIdentities>,
        super::control_relations::ControlRelationCapacity,
    > {
        self.release_contract_case_identities();
        let bytes = identities.retained_bytes();
        #[cfg(test)]
        if bytes.saturating_add(self.contract_case_identity_bytes())
            > CONTRACT_CASE_IDENTITY_POOL_BYTES.with(std::cell::Cell::get)
        {
            return Err(super::control_relations::ControlRelationCapacity {
                requested_bytes: bytes,
                available_bytes: 0,
            });
        }
        self.admit_control_relation_bytes(bytes)?;
        let identities = std::rc::Rc::new(identities);
        self.contract_case_identities = Some(ContractCaseIdentitySlot {
            file,
            identities: std::rc::Rc::clone(&identities),
            bytes,
        });
        Ok(identities)
    }

    pub(super) fn set_pinned_downstream_row_holders(&mut self, count: usize) {
        self.pinned_downstream_row_holders = count;
    }

    /// Current terminal state, excluding already reported file skips.
    pub(super) fn current_budget_exhausted(&self) -> bool {
        self.budget_exhausted
            || self.typestate.semantic_budget_exhausted()
            || self.value_flow.semantic_budget_exhausted()
            || self.value_flow.query_budget_exhausted()
            || self.type_flow.semantic_budget_exhausted()
    }

    pub(super) fn call_binding_admission_marker(&self) -> CallBindingAdmissionProof {
        assert!(
            !self
                .call_binding_proof_armed
                .swap(true, std::sync::atomic::Ordering::Relaxed)
        );
        CallBindingAdmissionProof {
            armed: self.call_binding_proof_armed.clone(),
            before: (
                self.budget.refusal_count(),
                self.diagnostics.len(),
                self.retained_capacity_refusals,
                self.other_retained_refusals,
            ),
        }
    }

    fn capture_call_binding_refusal_need(
        &mut self,
        file: &ProjectFile,
        artifact: &Arc<SemanticArtifact>,
        snapshot_bytes: Option<usize>,
    ) {
        // The outer skip checker runs after the refused artifact drops. Census
        // only its armed refusal path, while this admission still owns it.
        if !self
            .call_binding_proof_armed
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return;
        }
        if let Some(snapshot_bytes) = snapshot_bytes
            && let Ok(lane) = crate::analyzer::semantic::retained_artifact_bytes(file, artifact)
            && let Some(lane_need) = lane.checked_add(snapshot_bytes)
        {
            self.file_admission_needs.insert(
                file.clone(),
                (
                    // Publication charges only the artifact to the resident.
                    crate::analyzer::semantic::service::semantic_artifact_retained_bytes(artifact),
                    lane_need,
                    crate::analyzer::semantic::artifact_resident_refused(artifact),
                ),
            );
        }
    }

    pub(super) fn skip_oversized_call_binding_file(
        &mut self,
        file: &ProjectFile,
        before: (usize, usize, usize, usize),
    ) -> bool {
        let (work_refusals, diagnostic_start, capacity_refusals, other_refusals) = before;
        // Work-lane exhaustion and unknown retained refusals remain terminal.
        if !self.budget_exhausted
            || self.budget.refusal_count() != work_refusals
            || self.retained_capacity_refusals == capacity_refusals
            || self.other_retained_refusals != other_refusals
            || self.typestate.semantic_budget_exhausted()
            || self.value_flow.semantic_budget_exhausted()
            || self.value_flow.query_budget_exhausted()
            || self.type_flow.semantic_budget_exhausted()
        {
            return false;
        }
        let path = crate::path_utils::rel_path_string(file);
        let new = &self.diagnostics[diagnostic_start..];
        let retained_reason = |d: &CodeQueryDiagnostic| {
            d.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                && !d.exhausted_roots.is_empty()
                && d.exhausted_roots
                    .iter()
                    .all(|root| root.lane == "semantic/retained_bytes" && root.path == path)
        };
        let Some(reason) = new.iter().position(retained_reason) else {
            return false;
        };
        if new.iter().any(|d| {
            d.incompleteness == Incompleteness::Operational(DerivationExecutionCause::Budget)
                && !retained_reason(d)
        }) {
            return false;
        }
        let reason = diagnostic_start + reason;
        let Some(&(resident_need, lane_need, resident_attempt)) =
            self.file_admission_needs.get(file)
        else {
            return false;
        };
        let effective = self
            .workspace
            .retention_budget()
            .capacity_bytes()
            .saturating_sub(self.workspace.retention_budget().process_required_bytes());
        if lane_need <= self.limits.max_retained_bytes
            || (resident_attempt && resident_need <= effective)
        {
            return false;
        }
        // dual-write: semantic_limit_reached
        self.mark_execution_dependent();
        self.cache.remove(file);
        self.release_unreferenced_artifacts();
        self.semantic_limit_reached = true;
        self.budget_exhausted = false;
        // Annotate the typed refusal already recorded for f, preserving its
        // original attempted charge and file attribution.
        let original_reason = self
            .exhausted_reasons
            .get(&reason)
            .expect("retained refusal has its original reason");
        let entry = self.diagnostics[reason]
            .exhausted_roots
            .first()
            .expect("retained refusal has an exhausted root");
        self.diagnostics[reason].message =
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
                format_args!(
                    "{original_reason}: {}; call_bindings skipped file {path}: standalone resident_need={resident_need}, effective_capacity={effective}, lane_need={lane_need}, lane_cap={}",
                    entry.render(),
                    self.limits.max_retained_bytes
                ),
            );
        true
    }

    pub(super) fn release_unreferenced_artifacts(&mut self) {
        if self.pinned_downstream_row_holders == 0
            && self.artifact_window.is_none()
            && self.artifact_window_file.is_none()
        {
            self.release_artifact_window();
        }
    }

    pub(super) fn into_receipt(mut self) -> Option<CodeQuerySemanticReceipt> {
        // Retained dispatch syntax is the query's optional cache. Sessions over
        // files outside a lease window hold artifacts that no lease accounts
        // for, so they are dropped with the query rather than handed on.
        self.evict_prepared_source_dispatch();
        let (execution_before, execution_child) = self.receipt_execution.take()?;
        assert!(
            execution_child.charge_traversal(self.traversal_steps),
            "RQL traversal delta must fit the forked execution budget"
        );

        let execution_charge = execution_child
            .charge_since(&execution_before)
            .expect("a forked execution child extends its exact starting state");
        assert!(
            self.artifact_window.is_none()
                && self.artifact_window_file.is_none()
                && self
                    .prepared_source_dispatch
                    .read(&memo_attribution(self.workspace.analyzer()), |memo| memo
                        .is_empty()),
            "the pipeline releases its final result-contract file window"
        );
        let artifact_charge = self.artifact_leases.into_charge();
        Some(CodeQuerySemanticReceipt::new(
            self.budget.into_child_charge(),
            execution_before,
            execution_charge,
            artifact_charge,
        ))
    }

    fn cached_value(
        &mut self,
        file: &ProjectFile,
        cached: CachedSemanticMaterialization,
        file_local_completeness: bool,
    ) -> Result<
        (
            Arc<SemanticArtifact>,
            SemanticSourceSnapshot,
            SemanticQueryQuality,
        ),
        ArtifactUnavailable,
    > {
        match cached {
            CachedSemanticMaterialization::Outcome {
                outcome,
                source,
                source_refusal,
            } => {
                let quality =
                    self.publish_outcome_diagnostics(file, &outcome, file_local_completeness);
                if matches!(outcome, SemanticOutcome::Cancelled { .. }) {
                    return Err(ArtifactUnavailable::CANCELLED);
                }
                let Some(value) = outcome.available_value().cloned() else {
                    return Err(ArtifactUnavailable::of_outcome(&outcome));
                };
                match source {
                    Some(source) => Ok((value, source, quality)),
                    None => Err(self.report_source_refusal(
                        file,
                        source_refusal.expect(
                            "an artifact outcome without a source records its source refusal",
                        ),
                    )),
                }
            }
            refused => Err(self.publish_cached_refusal(file, &refused)),
        }
    }

    /// Publish the diagnostic for a cached outcome's native cause and return
    /// its quality. Both the source-requiring and the artifact-only cache-hit
    /// adapters publish through here; the hit never re-materializes, so the
    /// diagnostic is deduplicated against the one the producer attached.
    fn publish_outcome_diagnostics(
        &mut self,
        file: &ProjectFile,
        outcome: &SemanticOutcome<Arc<SemanticArtifact>>,
        file_local_completeness: bool,
    ) -> SemanticQueryQuality {
        if matches!(outcome, SemanticOutcome::Cancelled { .. }) {
            self.report_cancelled_outcome(file, "semantic materialization was cancelled");
            return SemanticQueryQuality::default();
        }
        self.report_incomplete_outcome(outcome, file, "artifact", file_local_completeness)
            .map_or_else(
                SemanticQueryQuality::default,
                SemanticQueryQuality::unproven_partial,
            )
    }

    /// Publish the diagnostic of a cached non-outcome failure and return its
    /// typed cause.
    fn publish_cached_refusal(
        &mut self,
        file: &ProjectFile,
        cached: &CachedSemanticMaterialization,
    ) -> ArtifactUnavailable {
        match cached {
            CachedSemanticMaterialization::Outcome { .. } => {
                unreachable!("a cached outcome is published by publish_outcome_diagnostics")
            }
            CachedSemanticMaterialization::OperationalRefusal(refusal, reason) => {
                self.mark_execution_dependent();
                self.push_diagnostic(
                    refusal.code(),
                    refusal.cause,
                    CodeQueryDiagnosticImpact::Incomplete,
                    file,
                    reason.as_ref(),
                );
            }
            CachedSemanticMaterialization::FileBudgetExhausted => {
                self.push_exhausted_diagnostic(
                    file,
                    "semantic materialization file budget exhausted",
                    "semantic/files",
                    None,
                );
            }
            CachedSemanticMaterialization::RetainedBudgetExhausted => {
                self.push_exhausted_diagnostic(
                    file,
                    "semantic retained-artifact byte budget exhausted",
                    "semantic/retained_bytes",
                    None,
                );
            }
        }
        cached
            .refusal()
            .expect("a non-outcome cache entry records a refusal")
    }

    fn partial_outcome_code<T>(
        outcome: &SemanticOutcome<T>,
    ) -> (CodeQueryDiagnosticCode, Incompleteness) {
        let cause = match outcome {
            SemanticOutcome::Cancelled { .. } => {
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            }
            SemanticOutcome::ExceededBudget { .. } => {
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            }
            SemanticOutcome::Complete { .. }
            | SemanticOutcome::Ambiguous { .. }
            | SemanticOutcome::Unknown { .. }
            | SemanticOutcome::Unsupported { .. }
            | SemanticOutcome::Unproven { .. } => Incompleteness::Content,
        };
        (CodeQueryDiagnosticCode::SemanticAnalysisPartial, cause)
    }

    fn exact_source(
        &mut self,
        file: &ProjectFile,
        artifact: &SemanticArtifact,
    ) -> Result<SemanticSourceSnapshot, SemanticSourceRefusal> {
        let Some(source) = self.workspace.analyzer().indexed_source(file) else {
            let refusal = SemanticSourceRefusal::Unavailable;
            self.report_source_refusal(file, refusal);
            return Err(refusal);
        };
        self.exact_source_snapshot(file, artifact, SemanticSourceSnapshot::new(source))
    }

    fn exact_source_snapshot(
        &mut self,
        file: &ProjectFile,
        artifact: &SemanticArtifact,
        source: SemanticSourceSnapshot,
    ) -> Result<SemanticSourceSnapshot, SemanticSourceRefusal> {
        let Some(variant) = self.workspace.analyzer().selected_parse_variant(file) else {
            let refusal = SemanticSourceRefusal::ParseVariantUnavailable;
            self.report_source_refusal(file, refusal);
            return Err(refusal);
        };
        if ContentIdentity::from_source_bytes(source.source.as_bytes(), file.language(), variant)
            != artifact.key().revision().content()
        {
            let refusal = SemanticSourceRefusal::ArtifactRevisionMismatch;
            self.report_source_refusal(file, refusal);
            return Err(refusal);
        }
        Ok(source)
    }

    fn report_source_refusal(
        &mut self,
        file: &ProjectFile,
        refusal: SemanticSourceRefusal,
    ) -> ArtifactUnavailable {
        let (unavailable, message) = match refusal {
            SemanticSourceRefusal::Unavailable => (
                ArtifactUnavailable::PROVIDER,
                "semantic artifact source is unavailable for public range conversion",
            ),
            SemanticSourceRefusal::ParseVariantUnavailable => {
                self.push_source_generation_changed(file);
                return ArtifactUnavailable::SNAPSHOT;
            }
            SemanticSourceRefusal::ArtifactRevisionMismatch => {
                self.mark_execution_dependent();
                (
                    ArtifactUnavailable::SNAPSHOT,
                    "source generation changed before semantic result projection; retry the query for a coherent snapshot",
                )
            }
        };
        self.push_diagnostic(
            unavailable.code(),
            unavailable.cause(),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            message,
        );
        unavailable
    }

    pub(super) fn push_source_generation_changed(&mut self, file: &ProjectFile) {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=snapshot",
                file!(),
                line!()
            )
        });
        self.mark_execution_dependent();
        self.push_diagnostic_with_cause(
            (CodeQueryDiagnosticCode::SemanticResultsOmitted, Incompleteness::Operational(DerivationExecutionCause::Snapshot)),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            "source generation changed between structural matching and semantic projection; retry the query for a coherent snapshot",
        );
    }

    fn exhaust_procedure_selection_budget(
        &mut self,
        file: &ProjectFile,
        exceeded: SemanticBudgetExceeded,
    ) {
        self.budget_exhausted = true;
        self.push_exhausted_diagnostic(
            file,
            "semantic input capacity exhausted during procedure selection",
            &format!("semantic/{}", exceeded.dimension().label()),
            Some(CodeQueryExhaustedCharge {
                attempted: exceeded.attempted(),
                limit: exceeded.limit(),
            }),
        );
    }

    fn exhaust_traversal_budget(&mut self, file: &ProjectFile, operation: &str) {
        // An unbounded semantic walk cannot exhaust a work allowance.
        self.budget_exhausted = true;
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticBudgetExhausted,
            Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Budget),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            &format!("semantic input capacity exhausted during {operation}"),
        );
    }

    fn capability_quality(
        &mut self,
        file: &ProjectFile,
        artifact: &SemanticArtifact,
        required: &[SemanticCapability],
    ) -> SemanticQueryQuality {
        let mut quality = SemanticQueryQuality::default();
        for &capability in required {
            match artifact.capabilities().support(capability) {
                CapabilitySupport::Complete => {}
                CapabilitySupport::Partial => {
                    let reason = format!("semantic capability `{}` is partial", capability.label());
                    self.record_diagnostic(
                        (
                            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                            Incompleteness::Content,
                        ),
                        CodeQueryDiagnosticImpact::Incomplete,
                        file,
                        brokk_bifrost_core::bounded_prose!("{reason}"),
                        Vec::new(),
                        SemanticDiagnosticScope::Adapter,
                    );
                    quality = quality.combine(&SemanticQueryQuality::partial(reason));
                }
                CapabilitySupport::Unsupported => {
                    let reason = format!(
                        "semantic capability `{}` is unsupported",
                        capability.label()
                    );
                    self.record_diagnostic(
                        (
                            CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
                            Incompleteness::Content,
                        ),
                        CodeQueryDiagnosticImpact::Incomplete,
                        file,
                        brokk_bifrost_core::bounded_prose!("{reason}"),
                        Vec::new(),
                        SemanticDiagnosticScope::Adapter,
                    );
                    quality = quality.combine(&SemanticQueryQuality::partial(reason));
                }
            }
        }
        quality
    }

    /// Publish the refusal from the flow operation's independent grant.
    /// The query ledger still owns its own admission and traversal.
    pub(super) fn report_seed_admission_refusal(
        &mut self,
        file: &ProjectFile,
        exceeded: SemanticBudgetExceeded,
    ) {
        self.push_exhausted_diagnostic(
            file,
            "flow seed artifact admission exhausted",
            &format!("semantic/{}", exceeded.dimension().label()),
            Some(CodeQueryExhaustedCharge {
                attempted: exceeded.attempted(),
                limit: exceeded.limit(),
            }),
        );
    }

    /// Push one diagnostic that attributes exhausted work to this file.
    ///
    /// The rendered message names the file, the lane and the charge that did
    /// not fit, and the same values ride the diagnostic's `exhausted_roots`
    /// so a consumer reads them without parsing prose (#3194).
    fn push_lease_refusal(&mut self, file: &ProjectFile, error: SemanticArtifactLeaseError) {
        match error {
            SemanticArtifactLeaseError::Capacity(_) => {
                self.retained_capacity_refusals = self.retained_capacity_refusals.saturating_add(1)
            }
            _ => self.other_retained_refusals = self.other_retained_refusals.saturating_add(1),
        }
        if let SemanticArtifactLeaseError::Memory(exceeded) = error {
            self.mark_execution_dependent();
            super::push_memory_budget_diagnostic(
                &mut self.diagnostics,
                exceeded,
                "semantic/retained_bytes",
            );
        } else {
            self.push_exhausted_diagnostic(
                file,
                &error.to_string(),
                "semantic/retained_bytes",
                None,
            );
        }
    }

    fn push_exhausted_diagnostic(
        &mut self,
        file: &ProjectFile,
        reason: &str,
        lane: &str,
        charge: Option<CodeQueryExhaustedCharge>,
    ) {
        brokk_bifrost_core::profiling::note_with(|| {
            format!(
                "policy.units unbounded origin={}:{} cause=budget:semantic lane={lane} detail={reason}",
                file!(),
                line!()
            )
        });
        self.mark_execution_dependent();
        let entry = CodeQueryExhaustedRoot {
            path: crate::path_utils::rel_path_string(file),
            procedure: None,
            lane: lane.to_string(),
            stage: None,
            budget: None,
            charge,
            feedback_iteration: None,
        };
        let message = brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
            brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE,
            format_args!("{reason}: {}", entry.render()),
        );
        let index = self.record_diagnostic(
            (
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            ),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            message,
            vec![entry],
            SemanticDiagnosticScope::File {
                withholds_file_only: false,
            },
        );
        if let Some(index) = index {
            self.exhausted_reasons
                .entry(index)
                .or_insert_with(|| reason.to_owned());
        }
    }

    /// Name why a semantic outcome is not complete, in the diagnostic
    /// vocabulary every semantic step shares, and return that reason. `None`
    /// for a complete outcome. `subject` names what the provider returned, for
    /// the message.
    ///
    /// A step that turns such an outcome into truncated rows must report it
    /// here: a truncation without an `Incomplete` diagnostic names no cause.
    fn report_incomplete_outcome<T>(
        &mut self,
        outcome: &SemanticOutcome<T>,
        file: &ProjectFile,
        subject: &str,
        file_local_completeness: bool,
    ) -> Option<String> {
        let (code, reason) = match outcome {
            SemanticOutcome::Complete { .. } => return None,
            SemanticOutcome::Ambiguous { .. } => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                format!("semantic provider returned an ambiguous {subject}"),
            ),
            SemanticOutcome::Unknown { .. } => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                format!("semantic provider returned an unknown partial {subject}"),
            ),
            SemanticOutcome::Unproven { .. } => (
                CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                format!("semantic provider returned an unproven partial {subject}"),
            ),
            SemanticOutcome::Unsupported { capability, .. } => (
                CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
                format!(
                    "semantic capability `{}` is unsupported",
                    capability.label()
                ),
            ),
            SemanticOutcome::ExceededBudget { exceeded, .. } => {
                self.mark_execution_dependent();
                self.budget_exhausted = true;
                (
                    CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                    exceeded.to_string(),
                )
            }
            SemanticOutcome::Cancelled { .. } => {
                unreachable!("a cancelled outcome is reported by report_cancelled_outcome")
            }
        };
        self.record_diagnostic(
            (code, Self::partial_outcome_code(outcome).1),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                if code == CodeQueryDiagnosticCode::SemanticBudgetExhausted {
                    brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                } else {
                    0
                },
                format_args!("{reason}"),
            ),
            Vec::new(),
            if matches!(outcome, SemanticOutcome::Unsupported { .. }) {
                SemanticDiagnosticScope::Adapter
            } else {
                SemanticDiagnosticScope::File {
                    withholds_file_only: file_local_completeness
                        && matches!(
                            outcome,
                            SemanticOutcome::Ambiguous { .. }
                                | SemanticOutcome::Unknown { .. }
                                | SemanticOutcome::Unproven { .. }
                        ),
                }
            },
        );
        Some(reason)
    }

    fn report_cancelled_outcome(&mut self, file: &ProjectFile, message: &str) {
        self.mark_execution_dependent();
        self.push_diagnostic(
            CodeQueryDiagnosticCode::Cancelled,
            Incompleteness::Operational(brokk_bifrost_rql::DiagnosticExecutionCause::Cancelled),
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            message,
        );
    }

    pub(super) fn push_diagnostic(
        &mut self,
        code: CodeQueryDiagnosticCode,
        incompleteness: Incompleteness,
        impact: CodeQueryDiagnosticImpact,
        file: &ProjectFile,
        message: &str,
    ) {
        self.push_diagnostic_with_cause((code, incompleteness), impact, file, message);
    }

    pub(super) fn push_unnamed_external_boundary_diagnostic(&mut self, file: &ProjectFile) {
        self.push_dispatch_partial_diagnostic(
            file,
            "dispatch reached an unnamed external boundary whose callee identity could not be proven",
        );
    }

    pub(super) fn push_consulted_import_gap_diagnostic(&mut self, file: &ProjectFile) {
        self.push_dispatch_partial_diagnostic(
            file,
            "dispatch depended on a consulted or competing Rust import gap whose binding remained open",
        );
    }

    pub(super) fn push_interrupted_dispatch_targets_diagnostic(
        &mut self,
        file: &ProjectFile,
        incompleteness: Incompleteness,
    ) {
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            incompleteness,
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            "dispatch targets are incomplete because dispatch encountered an operational stop",
        );
    }

    pub(super) fn push_truncated_dispatch_targets_diagnostic(
        &mut self,
        file: &ProjectFile,
        incompleteness: Incompleteness,
    ) {
        self.push_diagnostic(
            CodeQueryDiagnosticCode::SemanticAnalysisPartial,
            incompleteness,
            CodeQueryDiagnosticImpact::Incomplete,
            file,
            "dispatch targets were truncated by an operational limit",
        );
    }

    pub(super) fn push_dispatch_partial_diagnostic(&mut self, file: &ProjectFile, message: &str) {
        let code = CodeQueryDiagnosticCode::SemanticAnalysisPartial;
        let message = message.to_string();
        let withheld_rows_path = Some(super::rel_path_string(file));
        let key = (
            code,
            file.clone(),
            message.as_str().to_owned(),
            withheld_rows_path.clone(),
        );
        if self
            .reporting
            .reported
            .get(&key)
            .is_some_and(|(generation, _)| *generation == self.diagnostics_generation)
        {
            return;
        }
        GapCapture::record_gap_site(
            code,
            WorkspaceRelativePath::try_from_path(file.rel_path())
                .ok()
                .and_then(|path| GapSite::site(path, None, &message)),
        );
        // These callers report missing dispatch rows at a source call site;
        // target identities are evidence on rows anchored in this file.
        let _proof = GapCapture::local_diagnostic_proof(
            code,
            WorkspaceRelativePath::try_from_path(file.rel_path()).ok(),
        );
        let diagnostic = super::QueryExecutionState::diagnostic(
            self.workspace.analyzer(),
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths: super::DiagnosticOriginPaths::single_file(file),
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness: Incompleteness::Content,
                related: Vec::new(),
                source: None,
                code,
                impact: CodeQueryDiagnosticImpact::Incomplete,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(file).config_label(),
                message: brokk_bifrost_core::bounded_prose!("{message}"),
                exhausted_roots: Vec::new(),
                withheld_rows_path,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            None,
        );
        self.reporting
            .reported
            .insert(key, (self.diagnostics_generation, self.diagnostics.len()));
        self.diagnostics.push(diagnostic);
    }

    fn push_diagnostic_with_cause(
        &mut self,
        (code, incompleteness): (CodeQueryDiagnosticCode, Incompleteness),
        impact: CodeQueryDiagnosticImpact,
        file: &ProjectFile,
        message: &str,
    ) {
        self.record_diagnostic(
            (code, incompleteness),
            impact,
            file,
            brokk_bifrost_core::bounded_output::BoundedProse::format_reserving(
                if code == CodeQueryDiagnosticCode::SemanticBudgetExhausted {
                    brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
                } else {
                    0
                },
                format_args!("{message}"),
            ),
            Vec::new(),
            if code == CodeQueryDiagnosticCode::SemanticCapabilityUnsupported {
                SemanticDiagnosticScope::Adapter
            } else {
                SemanticDiagnosticScope::File {
                    withholds_file_only: false,
                }
            },
        );
    }

    fn record_diagnostic(
        &mut self,
        (code, incompleteness): (CodeQueryDiagnosticCode, Incompleteness),
        impact: CodeQueryDiagnosticImpact,
        file: &ProjectFile,
        message: brokk_bifrost_core::bounded_output::BoundedProse,
        exhausted_roots: Vec<CodeQueryExhaustedRoot>,
        scope: SemanticDiagnosticScope,
    ) -> Option<usize> {
        if impact == CodeQueryDiagnosticImpact::Incomplete {
            self.lock_incomplete_events = self.lock_incomplete_events.saturating_add(1);
        }
        if let Some(capture) = &mut self.lock_diagnostic_capture {
            capture.push(super::locks::LockDiagnostic {
                code,
                incompleteness,
                impact,
                file: file.clone(),
                message: message.as_str().to_owned(),
                replayable: exhausted_roots.is_empty()
                    && match scope {
                        SemanticDiagnosticScope::Adapter => {
                            code == CodeQueryDiagnosticCode::SemanticCapabilityUnsupported
                        }
                        SemanticDiagnosticScope::File {
                            withholds_file_only: false,
                        } => code != CodeQueryDiagnosticCode::SemanticCapabilityUnsupported,
                        SemanticDiagnosticScope::File {
                            withholds_file_only: true,
                        } => false,
                    },
            });
        }
        let origin_paths = match scope {
            SemanticDiagnosticScope::File { .. } if incompleteness == Incompleteness::Content => {
                super::DiagnosticOriginPaths::single_file(file)
            }
            _ => super::DiagnosticOriginPaths::Global,
        };
        let withheld_rows_path = if matches!(
            scope,
            SemanticDiagnosticScope::File {
                withholds_file_only: true
            }
        ) && incompleteness == Incompleteness::Content
        {
            super::attributed_rows_path(file)
        } else {
            None
        };
        let key = (
            code,
            file.clone(),
            message.as_str().to_owned(),
            withheld_rows_path.clone(),
        );
        // The caller's `withholds_file_only` proof is distinct from ordinary
        // semantic gaps, which can concern arbitrary files.
        let _proof = (impact == CodeQueryDiagnosticImpact::Incomplete
            && incompleteness == Incompleteness::Content
            && exhausted_roots.is_empty()
            && matches!(
                code,
                CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    | CodeQueryDiagnosticCode::SemanticCapabilityUnsupported
            ))
        .then_some(withheld_rows_path.as_deref())
        .flatten()
        .map(|path| {
            GapCapture::local_diagnostic_proof(code, WorkspaceRelativePath::new(path).ok())
        });
        let diagnostic = super::QueryExecutionState::diagnostic(
            self.workspace.analyzer(),
            CodeQueryDiagnostic::new(CodeQueryDiagnostic {
                origin_paths,
                ambiguity_sites: Vec::new(),
                has_non_utf8_refusal: false,
                refusal_sites: Default::default(),
                undecided_call_sites: Default::default(),
                call_relation_facts: None,
                uses_omissions: Vec::new(),
                incompleteness,
                related: Vec::new(),
                source: None,
                code,
                impact,
                branch: Vec::new(),
                language: crate::analyzer::common::language_for_file(file).config_label(),
                message,
                exhausted_roots,
                withheld_rows_path,
                step_index: None,
                step_op: None,
                no_rows_reason: None,
                cause_codes: Vec::new(),
            }),
            incompleteness.execution_cause(),
        );
        if let Some(&(generation, index)) = self.reporting.reported.get(&key) {
            if generation == self.diagnostics_generation {
                self.diagnostics[index]
                    .origin_paths
                    .merge(&diagnostic.origin_paths);
                return Some(index);
            }
            if let Some(existing) = self.diagnostics.iter_mut().rev().find(|existing| {
                existing.code == diagnostic.code
                    && existing.language == diagnostic.language
                    && existing.branch.is_empty()
                    && existing.withheld_rows_path == diagnostic.withheld_rows_path
                    && existing.message == diagnostic.message
            }) {
                existing.origin_paths.merge(&diagnostic.origin_paths);
            }
            return None;
        }
        if diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete
            && diagnostic.incompleteness == Incompleteness::Content
            && matches!(scope, SemanticDiagnosticScope::File { .. })
        {
            GapCapture::record_gap_site(
                code,
                WorkspaceRelativePath::try_from_path(file.rel_path())
                    .ok()
                    .and_then(|path| GapSite::site(path, None, &diagnostic.message)),
            );
        }
        let index = self.diagnostics.len();
        self.reporting
            .reported
            .insert(key, (self.diagnostics_generation, index));
        self.diagnostics.push(diagnostic);
        Some(index)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JavascriptExactReceiverForm {
    Literal,
    Template,
    StringConstructor,
    Recovered,
}

fn javascript_exact_receiver_form(
    source: &str,
    range: crate::analyzer::Range,
) -> Option<JavascriptExactReceiverForm> {
    let language = crate::analyzer::parser_language_for(crate::analyzer::Language::JavaScript)?;
    let mut parser = tree_sitter::Parser::new();
    if parser.set_language(&language).is_err() {
        return None;
    }
    let tree = parser.parse(source, None)?;
    let mut node = node_at_exact_range(tree.root_node(), range)?;
    let mut recovered = node.has_error() || node.is_error() || node.is_missing();
    while node.kind() == "parenthesized_expression" && node.named_child_count() == 1 {
        node = node.named_child(0)?;
        recovered |= node.has_error() || node.is_error() || node.is_missing();
    }
    let form = match node.kind() {
        "string" => Some(JavascriptExactReceiverForm::Literal),
        "template_string" => {
            // Substitutions and their coercions can run code that changes the
            // String prototype before the outer method lookup. Do not infer a
            // builtin target or acquire field slots for these receivers.
            if (0..node.named_child_count()).any(|i| {
                node.named_child(i)
                    .is_some_and(|child| child.kind() == "template_substitution")
            }) {
                return None;
            }
            (!node.parent().is_some_and(|parent| {
                parent.kind() == "call_expression"
                    && parent
                        .child_by_field_name("arguments")
                        .is_some_and(|arguments| arguments.id() == node.id())
            }))
            .then_some(JavascriptExactReceiverForm::Template)
        }
        "call_expression" => {
            let function = node.child_by_field_name("function")?;
            (function.kind() == "identifier"
                && function
                    .utf8_text(source.as_bytes())
                    .is_ok_and(|name| name == "String")
                && node.child_by_field_name("arguments").is_some())
            .then_some(JavascriptExactReceiverForm::StringConstructor)
        }
        _ => None,
    }?;
    if recovered && form != JavascriptExactReceiverForm::StringConstructor {
        Some(JavascriptExactReceiverForm::Recovered)
    } else {
        Some(form)
    }
}

fn node_at_exact_range<'tree>(
    root: tree_sitter::Node<'tree>,
    range: crate::analyzer::Range,
) -> Option<tree_sitter::Node<'tree>> {
    let mut found = None;
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.start_byte() == range.start_byte && node.end_byte() == range.end_byte {
            found = Some(node);
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
    found
}

/// Refine source-call timing with facts that apply only to one dispatch arm.
///
/// A deferred target boundary says the target body does not execute as an
/// ordinary invocation of this source call. Until async/generator resumption
/// has an exact schedule model, that arm is unknown. An explicit Go spawn has
/// already established that all work reached through the call is in a
/// different task, so a deferred target cannot weaken that fact.
fn dispatch_arm_execution_timing(
    source: ExecutionTiming,
    boundary: Option<&DispatchBoundaryKind>,
) -> ExecutionTiming {
    match boundary {
        Some(DispatchBoundaryKind::Deferred { .. }) if source != ExecutionTiming::DifferentTask => {
            ExecutionTiming::Unknown
        }
        _ => source,
    }
}

/// CFG-specific projection over the reusable request-local semantic context.
///
/// Later flow or typestate adapters can share the same coherent
/// materialization cache, diagnostics, cancellation, and work ledger without
/// depending on the CFG operation surface.
pub(super) struct CfgQueryAdapter<'context, 'workspace> {
    context: &'context mut SemanticQueryContext<'workspace>,
}

impl CfgQueryAdapter<'_, '_> {
    pub(super) fn procedure_of_match(&mut self, seed: &SeedMatch) -> Vec<SemanticProcedureValue> {
        self.context.procedure_of_match(seed)
    }

    pub(super) fn program_point_of_match(
        &mut self,
        seed: &SeedMatch,
    ) -> Vec<SemanticProgramPointValue> {
        self.context.program_point_of_match(seed)
    }

    pub(super) fn program_point_by_id(
        &mut self,
        procedure: &SemanticProcedureValue,
        id: &str,
    ) -> Vec<SemanticProgramPointValue> {
        self.context.program_point_by_id(procedure, id)
    }

    pub(super) fn procedure_of_declaration(
        &mut self,
        declaration: &DeclarationValue,
    ) -> Vec<SemanticProcedureValue> {
        self.context.procedure_of_declaration(declaration)
    }

    pub(super) fn callback_invocation_edges(
        &mut self,
        caller: &SemanticProcedureValue,
        max_outputs: usize,
    ) -> Vec<SemanticProcedureCallEdge> {
        self.context.callback_invocation_edges(caller, max_outputs)
    }

    pub(super) fn entry(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Option<SemanticProgramPointValue> {
        self.context.cfg_entry(procedure)
    }

    pub(super) fn exits(
        &mut self,
        procedure: &SemanticProcedureValue,
    ) -> Vec<SemanticProgramPointValue> {
        self.context.cfg_exits(procedure)
    }

    pub(super) fn successor_edges(
        &mut self,
        point: &SemanticProgramPointValue,
        max_outputs: usize,
    ) -> Vec<SemanticControlEdgeValue> {
        self.context.cfg_successor_edges(point, max_outputs)
    }

    pub(super) fn predecessor_edges(
        &mut self,
        point: &SemanticProgramPointValue,
        max_outputs: usize,
    ) -> Vec<SemanticControlEdgeValue> {
        self.context.cfg_predecessor_edges(point, max_outputs)
    }

    pub(super) fn edge_source(
        &mut self,
        edge: &SemanticControlEdgeValue,
    ) -> Option<SemanticProgramPointValue> {
        self.context.cfg_edge_source(edge)
    }

    pub(super) fn edge_target(
        &mut self,
        edge: &SemanticControlEdgeValue,
    ) -> Option<SemanticProgramPointValue> {
        self.context.cfg_edge_target(edge)
    }
}

impl SemanticProcedureValue {
    pub(super) fn coverage_complete(&self) -> bool {
        let evidence = procedure_evidence(&self.handle);
        self.quality.is_complete()
            && evidence
                .proof
                .establishes_complete_evidence(&evidence.completeness)
    }

    pub(super) fn reference(&self) -> SemanticProcedureReferenceValue {
        SemanticProcedureReferenceValue {
            file: self.file.clone(),
            key: self.handle.artifact().key().clone(),
            locator: self.handle.semantics().locator().clone(),
            source_range_holes: self.handle.semantics().source_range_holes().into(),
            public: self.public(),
            byte_span: self.byte_span(),
        }
    }

    /// Why this procedure cannot support a complete exact downstream
    /// selection, if materialization or enclosing-procedure discovery was
    /// partial. Local row families may still expose proven facts, but must not
    /// promote them to a complete selection while this quality is open.
    pub(super) fn exact_selection_incomplete_reason(&self) -> Option<String> {
        self.quality.exact_selection_incomplete_reason()
    }

    /// The procedure's public wire identity, so a derived row family can name
    /// the same procedure a `procedure` row does.
    pub(super) fn wire_id(&self) -> String {
        procedure_wire_id(&self.handle)
    }
    /// Locate the affected procedure using its held, validated source snapshot.
    /// This is not a source location for an unavailable dependency of the read.
    pub(super) fn diagnostic_source(&self) -> Option<super::CodeQuerySourceSpan> {
        #[cfg(test)]
        DIAGNOSTIC_SOURCE_RENDERS.with(|count| count.set(count.get() + 1));
        let mapping = procedure_source_mapping(&self.handle);
        if mapping.kind != SourceMappingKind::Exact {
            return None;
        }
        let location = public_semantic_location(mapping, &self.source);
        let span = byte_span(mapping);
        Some(super::CodeQuerySourceSpan {
            path: location.path,
            range: location.range,
            start_byte: span.start,
            end_byte: span.end,
        })
    }

    pub(super) fn related_gaps<'a>(
        &self,
        gaps: impl IntoIterator<Item = &'a crate::analyzer::semantic::SemanticGap>,
    ) -> Vec<super::CodeQueryRelatedSource> {
        gap_related_sources(gaps, |id| self.mapping_source(id))
    }

    pub(super) fn related_flow_reasons(
        &self,
        reasons: &[brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason],
    ) -> Vec<super::CodeQueryRelatedSource> {
        #[cfg(test)]
        RELATED_FLOW_REASON_RENDERS.with(|count| count.set(count.get() + 1));
        self.related_gaps(
            reasons
                .iter()
                .flat_map(|reason| match reason {
                    brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason::LoweringGap {
                        gaps,
                        ..
                    } => gaps.as_slice(),
                    brokk_bifrost_flow_api::flow_state::FlowStateIncompleteReason::PropertySnapshotBudgetExhausted { .. } => &[],
                    _ => &[],
                })
                .map(|id| {
                    self.handle
                        .semantics()
                        .gap(*id)
                        .expect("reason belongs to this procedure")
                }),
        )
    }

    pub(super) fn mapping_source(
        &self,
        id: crate::analyzer::semantic::SourceMappingId,
    ) -> super::CodeQuerySourceSpan {
        let mapping = self
            .handle
            .semantics()
            .source_mapping(id)
            .expect("validated row owns its source mapping");
        let location = public_semantic_location(mapping, &self.source);
        let span = byte_span(mapping);
        super::CodeQuerySourceSpan {
            path: location.path,
            range: location.range,
            start_byte: span.start,
            end_byte: span.end,
        }
    }

    pub(super) fn wire_path(&self) -> &str {
        procedure_source_mapping(&self.handle)
            .locator
            .path()
            .as_str()
    }

    pub(super) fn public(&self) -> CodeQueryProcedure {
        let procedure = self.handle.semantics();
        let mapping = procedure_source_mapping(&self.handle);
        let location = public_semantic_location(mapping, &self.source);
        CodeQueryProcedure {
            id: procedure_wire_id(&self.handle),
            artifact_id: self
                .handle
                .artifact()
                .key()
                .public_fingerprint()
                .to_string(),
            path: location.path,
            language: location.language,
            dialect: self.handle.artifact().key().language().stable_label(),
            procedure_kind: procedure.kind().label(),
            range: location.range,
            evidence: public_evidence(procedure_evidence(&self.handle), &self.quality),
        }
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        let public = self.public();
        super::CodeQueryResultRef::Procedure {
            id: public.id,
            path: public.path,
            procedure_kind: public.procedure_kind,
            range: public.range,
            source_owner: None,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        byte_span(procedure_source_mapping(&self.handle))
    }

    pub(super) fn source_text(&self) -> &str {
        &self.source.source
    }

    /// The exact source snapshot the procedure was lowered from.
    pub(super) fn source_arc(&self) -> Arc<str> {
        Arc::clone(&self.source.source)
    }

    /// One of the procedure's own program points as a pipeline value.
    ///
    /// A derived row family that names a point by its dense id needs the point
    /// row's public projection -- its wire id, its range, its boundary -- and
    /// that projection is only mintable from the artifact the procedure came
    /// from. Sharing the seed's file, source snapshot and quality is what makes
    /// the two rows agree about the same point (#2443).
    pub(super) fn point_value(&self, id: ProgramPointId) -> Option<SemanticProgramPointValue> {
        Some(SemanticProgramPointValue {
            handle: self.handle.point_handle(id)?,
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        })
    }

    /// One of the procedure's own control edges as a pipeline value.
    pub(super) fn edge_value(&self, id: ControlEdgeId) -> Option<SemanticControlEdgeValue> {
        Some(SemanticControlEdgeValue {
            handle: self.handle.control_edge_handle(id)?,
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        })
    }
}

impl SemanticProgramPointValue {
    pub(super) fn coverage_complete(&self) -> bool {
        let semantics = self.handle.procedure().semantics();
        semantics
            .point(self.handle.id())
            .and_then(|point| semantics.evidence_row(point.evidence))
            .is_some_and(|evidence| {
                self.quality.is_complete()
                    && evidence
                        .proof
                        .establishes_complete_evidence(&evidence.completeness)
            })
    }
    pub(super) fn procedure_value(&self) -> SemanticProcedureValue {
        SemanticProcedureValue {
            handle: self.handle.procedure().clone(),
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        }
    }

    pub(super) fn reference(&self) -> SemanticProgramPointReferenceValue {
        let procedure = SemanticProcedureValue {
            handle: self.handle.procedure().clone(),
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        };
        SemanticProgramPointReferenceValue {
            procedure: procedure.reference(),
            id: self.handle.id(),
            public: self.public(),
            byte_span: self.byte_span(),
        }
    }

    pub(super) fn exact_selection_incomplete_reason(&self) -> Option<String> {
        self.quality.exact_selection_incomplete_reason()
    }

    fn source_mapping(&self) -> &SourceMapping {
        let procedure = self.handle.procedure().semantics();
        let point = procedure
            .point(self.handle.id())
            .expect("validated program-point handle resolves in its procedure");
        procedure
            .source_mapping(point.source)
            .expect("validated program point has a source mapping")
    }

    pub(super) fn public(&self) -> CodeQueryProgramPoint {
        let procedure = self.handle.procedure();
        let point = procedure
            .semantics()
            .point(self.handle.id())
            .expect("validated program-point handle resolves in its procedure");
        let mapping = procedure
            .semantics()
            .source_mapping(point.source)
            .expect("validated program point has a source mapping");
        let location = public_semantic_location(mapping, &self.source);
        CodeQueryProgramPoint {
            id: program_point_wire_id(&self.handle),
            procedure_id: procedure_wire_id(procedure),
            path: location.path,
            language: location.language,
            range: location.range,
            boundary: point_boundary(&self.handle),
            event_count: point.events.len(),
            evidence: public_evidence(
                procedure
                    .semantics()
                    .evidence_row(point.evidence)
                    .expect("validated program point has evidence"),
                &self.quality,
            ),
        }
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        program_point_result_ref(self.point_ref())
    }

    pub(super) fn point_ref(&self) -> CodeQueryProgramPointRef {
        let public = self.public();
        CodeQueryProgramPointRef {
            id: public.id,
            procedure_id: public.procedure_id,
            path: public.path,
            range: public.range,
            boundary: public.boundary,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    /// The point's own source region as an analyzer range, for a derived row
    /// family that anchors its evidence on a program point rather than on a
    /// rendered row of its own (#2443).
    pub(super) fn source_range(&self) -> crate::analyzer::Range {
        let mapping = self.source_mapping();
        let span = mapping.locator.anchor().span();
        crate::analyzer::Range {
            start_byte: span.start_byte() as usize,
            end_byte: span.end_byte() as usize,
            start_line: span.start().line() as usize + 1,
            end_line: span.end().line() as usize + 1,
        }
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        byte_span(self.source_mapping())
    }
}

fn program_point_result_ref(point: CodeQueryProgramPointRef) -> super::CodeQueryResultRef {
    super::CodeQueryResultRef::ProgramPoint {
        id: point.id,
        procedure_id: point.procedure_id,
        path: point.path,
        range: point.range,
        boundary: point.boundary,
    }
}

impl SemanticControlEdgeValue {
    pub(super) fn coverage_complete(&self) -> bool {
        let semantics = self.handle.procedure().semantics();
        semantics
            .control_edge(self.handle.id())
            .and_then(|edge| semantics.evidence_row(edge.evidence))
            .is_some_and(|evidence| {
                self.quality.is_complete()
                    && evidence
                        .proof
                        .establishes_complete_evidence(&evidence.completeness)
            })
    }
    pub(super) fn reference(&self) -> SemanticControlEdgeReferenceValue {
        let procedure = SemanticProcedureValue {
            handle: self.handle.procedure().clone(),
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        };
        SemanticControlEdgeReferenceValue {
            procedure: procedure.reference(),
            id: self.handle.id(),
            public: self.public(),
            byte_span: self.byte_span(),
        }
    }

    pub(super) fn public(&self) -> CodeQueryControlEdge {
        let procedure = self.handle.procedure();
        let edge = procedure
            .semantics()
            .control_edge(self.handle.id())
            .expect("validated control-edge handle resolves in its procedure");
        let mapping = procedure
            .semantics()
            .source_mapping(edge.source)
            .expect("validated control edge has a source mapping");
        let location = public_semantic_location(mapping, &self.source);
        let source = SemanticProgramPointValue {
            handle: procedure
                .point_handle(edge.source_point)
                .expect("validated control edge source resolves"),
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        };
        let target = SemanticProgramPointValue {
            handle: procedure
                .point_handle(edge.target_point)
                .expect("validated control edge target resolves"),
            file: self.file.clone(),
            source: self.source.clone(),
            quality: self.quality.clone(),
        };
        CodeQueryControlEdge {
            id: control_edge_wire_id(&self.handle),
            procedure_id: procedure_wire_id(procedure),
            path: location.path,
            language: location.language,
            range: location.range,
            edge_kind: edge.kind.label(),
            source: source.point_ref(),
            target: target.point_ref(),
            evidence: public_evidence(
                procedure
                    .semantics()
                    .evidence_row(edge.evidence)
                    .expect("validated control edge has evidence"),
                &self.quality,
            ),
        }
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        let public = self.public();
        super::CodeQueryResultRef::ControlEdge {
            id: public.id,
            procedure_id: public.procedure_id,
            path: public.path,
            range: public.range,
            edge_kind: public.edge_kind,
            source_id: public.source.id,
            target_id: public.target.id,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        let edge = self
            .handle
            .procedure()
            .semantics()
            .control_edge(self.handle.id())
            .expect("validated control-edge handle resolves in its procedure");
        byte_span(
            self.handle
                .procedure()
                .semantics()
                .source_mapping(edge.source)
                .expect("validated control edge has a source mapping"),
        )
    }
}

impl SemanticCallResultValue {
    fn id_for_call(&self, call_id: &str) -> String {
        let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.call_result.v1");
        digest.push(call_id.as_bytes());
        digest.push(&self.ordinal.to_le_bytes());
        digest.push(&self.value.get().to_le_bytes());
        digest.finish().to_string()
    }

    pub(super) fn id(&self) -> String {
        self.id_for_call(&call_site_wire_id(&self.handle))
    }

    pub(super) fn coverage_complete(&self) -> bool {
        let semantics = self.handle.procedure().semantics();
        let Some(call) = semantics.call_site(self.handle.id()) else {
            return false;
        };
        semantics
            .evidence_row(call.evidence)
            .is_some_and(|evidence| {
                self.quality.is_complete()
                    && evidence
                        .proof
                        .establishes_complete_evidence(&evidence.completeness)
            })
    }

    pub(super) const fn source_mapping_exact(&self) -> bool {
        self.source_mapping_exact
    }

    pub(super) fn public_range_for_source_range(
        &self,
        range: crate::analyzer::Range,
    ) -> CodeQueryRange {
        super::render::range_for_offsets(
            &self.source.source,
            &self.source.line_starts,
            range.start_byte,
            range.end_byte,
        )
    }

    pub(super) fn public(&self) -> CodeQueryCallResult {
        let procedure = self.handle.procedure();
        let call = procedure
            .semantics()
            .call_site(self.handle.id())
            .expect("validated semantic call-result handle resolves");
        let mapping = procedure
            .semantics()
            .source_mapping(call.source)
            .expect("validated semantic call result has a source mapping");
        let point = procedure
            .point_handle(call.point)
            .expect("validated semantic call result has a point");
        let evidence = public_evidence(
            procedure
                .semantics()
                .evidence_row(call.evidence)
                .expect("validated semantic call result has evidence"),
            &self.quality,
        );
        let call_id = call_site_wire_id(&self.handle);
        CodeQueryCallResult {
            id: self.id_for_call(&call_id),
            site_id: self.site_id.clone(),
            site_ast_id: self.site_ast_id.clone(),
            call_id,
            procedure_id: procedure_wire_id(procedure),
            point_id: program_point_wire_id(&point),
            path: mapping.locator.path().as_str().to_string(),
            language: mapping.locator.language().language().config_label(),
            range: public_range(mapping, &self.source),
            ordinal: u64::try_from(self.ordinal)
                .expect("a semantic result ordinal fits the public integer domain"),
            value_id: u64::from(self.value.get()),
            proof: match evidence.proof {
                CodeQuerySemanticProof::Proven => "proven",
                CodeQuerySemanticProof::Unproven => "unproven",
            },
            completeness: match evidence.completeness {
                CodeQuerySemanticCompleteness::Complete => "complete",
                CodeQuerySemanticCompleteness::Partial => "partial",
            },
        }
    }

    pub(super) fn public_ref(&self) -> super::CodeQueryResultRef {
        let public = self.public();
        super::CodeQueryResultRef::CallResult {
            id: public.id,
            site_id: public.site_id,
            path: public.path,
            range: public.range,
            ordinal: public.ordinal,
        }
    }

    pub(super) fn file(&self) -> &ProjectFile {
        &self.file
    }

    pub(super) fn byte_span(&self) -> std::ops::Range<usize> {
        let procedure = self.handle.procedure();
        let call = procedure
            .semantics()
            .call_site(self.handle.id())
            .expect("validated semantic call-result handle resolves");
        byte_span(
            procedure
                .semantics()
                .source_mapping(call.source)
                .expect("validated semantic call result has a source mapping"),
        )
    }
}

fn public_evidence(
    evidence: &Evidence,
    quality: &SemanticQueryQuality,
) -> CodeQuerySemanticEvidence {
    let (proof, proof_reason) = match (&quality.proof_reason, &evidence.proof) {
        (Some(reason), _) => (
            CodeQuerySemanticProof::Unproven,
            Some(bounded_reason(reason)),
        ),
        (None, ProofStatus::Proven) => (CodeQuerySemanticProof::Proven, None),
        (None, ProofStatus::Unproven(reason)) => (
            CodeQuerySemanticProof::Unproven,
            Some(bounded_reason(reason)),
        ),
    };
    let (completeness, completeness_reason) =
        match (&quality.completeness_reason, &evidence.completeness) {
            (Some(reason), _) => (
                CodeQuerySemanticCompleteness::Partial,
                Some(bounded_reason(reason)),
            ),
            (None, EvidenceCompleteness::Complete) => {
                (CodeQuerySemanticCompleteness::Complete, None)
            }
            (None, EvidenceCompleteness::Partial(reason)) => (
                CodeQuerySemanticCompleteness::Partial,
                Some(bounded_reason(reason)),
            ),
        };
    super::results::public_semantic_evidence(
        proof == CodeQuerySemanticProof::Proven,
        completeness == CodeQuerySemanticCompleteness::Complete,
        proof_reason,
        completeness_reason,
    )
}

fn procedure_is_lexically_nested_in(
    descendant: &ProcedureHandle,
    ancestor: &ProcedureHandle,
) -> bool {
    if !Arc::ptr_eq(descendant.artifact(), ancestor.artifact()) {
        return false;
    }
    let artifact = descendant.artifact();
    let mut parent = descendant.semantics().lexical_parent();
    while let Some(parent_id) = parent {
        if parent_id == ancestor.id() {
            return true;
        }
        parent = artifact
            .procedure(parent_id)
            .expect("validated procedure parent exists")
            .lexical_parent();
    }
    false
}

/// A file-level callable can be a source child of the synthetic program
/// initializer without being a lexical capture child. When both source
/// mappings cover the entire file, the root initializer still owns that
/// callable for structural selection, while the callable's semantic
/// `lexical_parent` correctly remains absent for capture analysis.
fn procedure_is_owned_by_root_initializer(
    descendant: &ProcedureHandle,
    ancestor: &ProcedureHandle,
) -> bool {
    let is_root_initializer = ancestor.semantics().kind() == ProcedureKind::Initializer
        && ancestor.semantics().lexical_parent().is_none()
        && ancestor
            .semantics()
            .locator()
            .declaration()
            .segments()
            .last()
            .is_some_and(|segment| {
                segment.kind() == DeclarationSegmentKind::Initializer
                    && segment.name() == Some(FILE_INITIALIZER_SEGMENT_NAME)
            });
    is_root_initializer && descendant.id() != ancestor.id()
}

fn procedure_source_mapping(handle: &ProcedureHandle) -> &SourceMapping {
    handle
        .semantics()
        .source_mapping(handle.semantics().source())
        .expect("validated procedure has a source mapping")
}

/// The exact callable extent, which may be wider than its declaration anchor.
pub(super) fn procedure_callable_span(handle: &ProcedureHandle) -> SourceSpan {
    handle
        .semantics()
        .source_mappings()
        .iter()
        .find(|mapping| {
            mapping.kind == SourceMappingKind::Exact
                && mapping.locator.role() == SemanticRole::SourceMapping
        })
        .unwrap_or_else(|| procedure_source_mapping(handle))
        .locator
        .anchor()
        .span()
}

fn procedure_evidence(handle: &ProcedureHandle) -> &Evidence {
    handle
        .semantics()
        .evidence_row(handle.semantics().evidence())
        .expect("validated procedure has evidence")
}

pub(super) fn mapping_diagnostic_source(
    procedure: &ProcedureHandle,
    source: &str,
    line_starts: &[usize],
    id: crate::analyzer::semantic::SourceMappingId,
) -> super::CodeQuerySourceSpan {
    let mapping = procedure
        .semantics()
        .source_mapping(id)
        .expect("validated row owns its source mapping");
    let span = byte_span(mapping);
    super::CodeQuerySourceSpan {
        path: mapping.locator.path().as_str().to_owned(),
        range: super::render::range_for_offsets(source, line_starts, span.start, span.end),
        start_byte: span.start,
        end_byte: span.end,
    }
}

pub(super) fn gap_related_sources<'a>(
    gaps: impl IntoIterator<Item = &'a crate::analyzer::semantic::SemanticGap>,
    mut source: impl FnMut(crate::analyzer::semantic::SourceMappingId) -> super::CodeQuerySourceSpan,
) -> Vec<super::CodeQueryRelatedSource> {
    let mut seen = HashSet::default();
    gaps.into_iter()
        .filter_map(|gap| {
            let mut label = format!("{}/{}", gap.capability.label(), gap.kind.label());
            if gap.discharge != crate::analyzer::semantic::SemanticGapDischarge::None {
                use std::fmt::Write;
                write!(label, "/{:?}", gap.discharge).expect("writing to a string succeeds");
            }
            let related = super::CodeQueryRelatedSource {
                source: source(gap.source),
                label,
            };
            seen.insert(related.clone()).then_some(related)
        })
        .collect()
}

struct PublicSemanticLocation {
    path: String,
    language: &'static str,
    range: CodeQueryRange,
}

fn public_semantic_location(
    mapping: &SourceMapping,
    source: &SemanticSourceSnapshot,
) -> PublicSemanticLocation {
    PublicSemanticLocation {
        path: mapping.locator.path().as_str().to_string(),
        language: mapping.locator.language().language().config_label(),
        range: public_range(mapping, source),
    }
}

fn public_range(mapping: &SourceMapping, source: &SemanticSourceSnapshot) -> CodeQueryRange {
    let span = mapping.locator.anchor().span();
    super::render::range_for_offsets(
        &source.source,
        &source.line_starts,
        span.start_byte() as usize,
        span.end_byte() as usize,
    )
}

fn byte_span(mapping: &SourceMapping) -> std::ops::Range<usize> {
    let span = mapping.locator.anchor().span();
    super::byte_span_from_offsets(span.start_byte() as usize, span.end_byte() as usize)
}

fn point_boundary(handle: &ProgramPointHandle) -> Option<CodeQueryProgramPointBoundary> {
    let procedure = handle.procedure().semantics();
    let id = handle.id();
    if id == procedure.entry_point() {
        Some(CodeQueryProgramPointBoundary::Entry)
    } else if id == procedure.normal_exit_point() {
        Some(CodeQueryProgramPointBoundary::NormalExit)
    } else if id == procedure.exceptional_exit_point() {
        Some(CodeQueryProgramPointBoundary::ExceptionalExit)
    } else {
        None
    }
}

pub(crate) fn procedure_wire_id(handle: &ProcedureHandle) -> String {
    brokk_bifrost_flow_api::flow_state::procedure_wire_id(handle)
}

pub(crate) fn program_point_wire_id(handle: &ProgramPointHandle) -> String {
    brokk_bifrost_flow_api::flow_state::program_point_wire_id(handle)
}

pub(crate) fn semantic_value_wire_id(value: &ValueHandle) -> String {
    let identity = crate::analyzer::semantic::DurableValueIdentity::of(value)
        .expect("validated semantic value has a durable source identity");
    let mut digest = LengthDelimitedDigest::new(b"bifrost.code_query.semantic_value.v1");
    push_selected_interpretation(&mut digest, value.procedure());
    digest.push(
        value
            .procedure()
            .artifact()
            .key()
            .public_fingerprint()
            .as_bytes(),
    );
    identity.locator.push_stable_identity(&mut digest);
    digest.push(identity.role.as_bytes());
    if let Some(ordinal) = identity.ordinal {
        digest.push(&ordinal.to_le_bytes());
    }
    digest.finish().to_string()
}

pub(crate) fn control_edge_wire_id(handle: &ControlEdgeHandle) -> String {
    let procedure = handle.procedure();
    let edge = procedure
        .semantics()
        .control_edge(handle.id())
        .expect("validated control-edge handle resolves in its procedure");
    let mapping = procedure
        .semantics()
        .source_mapping(edge.source)
        .expect("validated control edge has a source mapping");
    let source = procedure
        .point_handle(edge.source_point)
        .expect("validated control edge source resolves");
    let target = procedure
        .point_handle(edge.target_point)
        .expect("validated control edge target resolves");
    let evidence = procedure
        .semantics()
        .evidence_row(edge.evidence)
        .expect("validated control edge has evidence");
    let mut digest = semantic_wire_digest(procedure.artifact().as_ref(), b"control_edge");
    push_selected_interpretation(&mut digest, procedure);
    push_locator(&mut digest, procedure.semantics().locator());
    // Source and evidence rows are allowed to carry distinct provenance even
    // when their public content is otherwise identical. Keep their local IDs
    // private, but include them in the artifact-scoped digest: validation
    // rejects an otherwise-identical edge with the same pair, making this
    // injective without tying the wire identity to control-edge storage order.
    digest.push(&edge.source.get().to_le_bytes());
    digest.push(&edge.evidence.get().to_le_bytes());
    push_locator(&mut digest, &mapping.locator);
    digest.push(edge.kind.label().as_bytes());
    digest.push(program_point_wire_id(&source).as_bytes());
    digest.push(program_point_wire_id(&target).as_bytes());
    push_evidence(&mut digest, procedure.semantics(), evidence);
    digest.finish().to_string()
}

pub(crate) fn call_site_wire_id(handle: &CallSiteHandle) -> String {
    let procedure = handle.procedure();
    let call = procedure
        .semantics()
        .call_site(handle.id())
        .expect("validated semantic call-site handle resolves");
    let mapping = procedure
        .semantics()
        .source_mapping(call.source)
        .expect("validated semantic call site has a source mapping");
    let mut digest = semantic_wire_digest(procedure.artifact().as_ref(), b"call_site");
    push_selected_interpretation(&mut digest, procedure);
    push_locator(&mut digest, procedure.semantics().locator());
    push_locator(&mut digest, &mapping.locator);
    digest.push(&call.id.get().to_le_bytes());
    digest.finish().to_string()
}

fn push_selected_interpretation(digest: &mut LengthDelimitedDigest, procedure: &ProcedureHandle) {
    match procedure.interpretation() {
        crate::analyzer::semantic::ProcedureInterpretation::Base => {}
        crate::analyzer::semantic::ProcedureInterpretation::CandidateAlternate => {
            digest.push(b"candidate-alternate");
        }
        crate::analyzer::semantic::ProcedureInterpretation::ExecutableAlternate => {
            digest.push(b"executable-alternate");
        }
    }
}

fn semantic_wire_digest(artifact: &SemanticArtifact, domain: &[u8]) -> LengthDelimitedDigest {
    let mut digest = LengthDelimitedDigest::new(b"bifrost-code-query-semantic-wire-id-v2");
    digest.push(artifact.key().public_fingerprint().as_bytes());
    digest.push(domain);
    digest
}

/// The shared locator digest recipe, exposed for row families outside this
/// module that identify a semantic target by its locator.
pub(super) fn push_locator_bytes(digest: &mut LengthDelimitedDigest, locator: &SemanticLocator) {
    push_locator(digest, locator);
}

fn push_locator(digest: &mut LengthDelimitedDigest, locator: &SemanticLocator) {
    locator.push_stable_identity(digest);
}

fn push_evidence(
    digest: &mut LengthDelimitedDigest,
    procedure: &ProcedureSemantics,
    evidence: &Evidence,
) {
    match &evidence.proof {
        ProofStatus::Proven => digest.push(b"proven"),
        ProofStatus::Unproven(reason) => {
            digest.push(b"unproven");
            digest.push(reason.as_bytes());
        }
    }
    match &evidence.completeness {
        EvidenceCompleteness::Complete => digest.push(b"complete"),
        EvidenceCompleteness::Partial(reason) => {
            digest.push(b"partial");
            digest.push(reason.as_bytes());
        }
    }
    for source in evidence
        .sources
        .iter()
        .filter_map(|id| procedure.source_mapping(*id))
    {
        push_locator(digest, &source.locator);
    }
}

#[cfg(test)]
#[allow(clippy::duplicate_mod)]
#[path = "../../../../../test-support/inline_project.rs"]
mod inline_project;

#[cfg(test)]
mod tests {
    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#21024: repeated candidate reasons inflated diagnostic payloads"
    )]
    fn coverage_reason_aggregation_keeps_order_and_counts() {
        use super::aggregate_coverage_reasons;
        assert!(aggregate_coverage_reasons(Vec::new()).is_empty());
        let values = ["a", "b", "a", "c", "b", "a"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(aggregate_coverage_reasons(values), ["a x3", "b x2", "c"]);
    }

    use super::super::CodeQuerySemanticRowLimits;
    use super::inline_project::{BuiltInlineTestProject, InlineTestProject};
    use super::*;
    use crate::analyzer::AnalyzerConfig;
    use crate::analyzer::Language;
    use crate::analyzer::semantic::{
        AdapterSemanticsVersion, BasicBlock, BlockId, CandidateCoverage, ConfigurationFingerprint,
        ContentIdentity, ControlEdgeId, ControlEdgeKind, DeclarationLocator, DeclarationSegment,
        DeclarationSegmentKind, DeferredInvocationKind, DependencyFingerprint, EvidenceId,
        ProcedureKind, ProcedureSemanticsParts, ProgramPointId, SemanticArtifactKey,
        SemanticArtifactLeaseSet, SemanticCapabilities, SemanticEvent, SemanticIrVersion,
        SemanticLanguage, SemanticRole, SourceMappingId, SourceMappingKind, SourceRevision,
        WorkspaceMountId, WorkspaceRelativePath,
    };
    use crate::analyzer::semantic::{ProgramPoint, SemanticBudgetDimension};
    use crate::structural::search::dispatch::DispatchCompleteness;
    use brokk_bifrost_analysis::test_support::source_anchor;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    fn missing_source_call_point_is_reported_incomplete() {
        let source = "function check(x) {}\nfunction f() { check(1); }\n";
        let project = InlineTestProject::with_language(Language::JavaScript)
            .file("main.js", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("main.js");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let start = source.find("check(1)").unwrap();
        let range = crate::analyzer::Range {
            start_byte: start,
            end_byte: start + 7,
            start_line: 1,
            end_line: 1,
        };
        assert!(context.call_site_identity_at_source(&file, range).is_none());
        assert!(context.take_diagnostics().iter().any(|d| d.code
            == CodeQueryDiagnosticCode::SemanticAnalysisPartial
            && d.impact == CodeQueryDiagnosticImpact::Incomplete));
    }

    #[test]
    #[hardwon(
        "#18732: syntax preparation deadline was reported and memoized as a provider failure"
    )]
    fn syntax_stop_cause_survives_semantic_request_replay() {
        use brokk_bifrost_analysis::analyzer::tree_sitter_analyzer::{
            FORCED_PARSE_TIMEOUT_PATHS, FORCED_VARIANT_STORE_FAILURE_PATHS,
        };
        struct Guard(
            &'static std::sync::Mutex<Vec<std::path::PathBuf>>,
            std::path::PathBuf,
        );
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.lock().unwrap().retain(|path| path != &self.1);
            }
        }
        for (fault, expected) in [
            (&FORCED_PARSE_TIMEOUT_PATHS, ArtifactUnavailable::BUDGET),
            (
                &FORCED_VARIANT_STORE_FAILURE_PATHS,
                ArtifactUnavailable::PROVIDER,
            ),
        ] {
            let project = InlineTestProject::with_language(Language::Rust)
                .file(
                    "Cargo.toml",
                    "[package]\nname='stop_case'\nversion='0.1.0'\nedition='2021'\n",
                )
                .file("src/lib.rs", "pub fn anchor() {}\n")
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let file = project.file("src/lib.rs");
            let guard = Guard(fault, file.abs_path());
            fault.lock().unwrap().push(guard.1.clone());
            let mut context =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            let (first, ledger) =
                crate::analyzer::capture_query_reads(workspace.analyzer(), || {
                    context.materialize(&file).err()
                });
            assert_eq!(first, Some(expected));
            assert!(!ledger.ambient_verdict().is_content());
            let attempts = context.attempts;
            assert!(attempts > 0);
            assert_eq!(context.materialize(&file).err(), Some(expected));
            assert_eq!(context.attempts, attempts);
            assert!(
                context
                    .diagnostics
                    .iter()
                    .any(|d| d.code == expected.code && d.incompleteness == expected.cause)
            );
            drop(guard);
            drop(context);
            let mut retry =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            assert!(retry.materialize(&file).is_ok());
        }
    }

    #[test]
    fn guarded_paths_resident_account_refunds_both_accounts_on_every_exit() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut context = SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits {
                max_retained_bytes: 4096,
                ..Default::default()
            },
        );
        context.artifact_window = Some(
            context
                .artifact_leases
                .begin_window(context.active_retained_bytes),
        );
        let starting = context.physical_retained_bytes();
        for exit in ["normal", "refusal", "cancellation", "error"] {
            let mut run = || -> Result<(), &'static str> {
                let account = GuardedPathsResidentAccount::new(&mut context);
                assert!(account.admit(2048));
                if exit == "refusal" {
                    assert!(!account.admit(4097));
                }
                if exit == "cancellation" {
                    let token = CancellationToken::new();
                    token.cancel();
                    if token.is_cancelled() {
                        return Ok(());
                    }
                }
                if exit == "error" {
                    return Err("injected error after retention");
                }
                Ok(())
            };
            assert_eq!(run().is_err(), exit == "error");
            assert_eq!(context.physical_retained_bytes(), starting, "{exit}");
            // The active counter alone cannot prove the window refund. An exact
            // reservation against its original headroom checks its second account.
            if let Some(window) = &context.artifact_window {
                drop(
                    window
                        .reserve_other_live_bytes(4096)
                        .expect("window headroom refunded"),
                );
            }
        }
    }

    /// The window reset keeps guarded-paths residency in `active_reservation`
    /// (never undercharged) while it drops every other recorded charge.
    #[test]
    fn guarded_paths_residency_stays_reserved_across_window_resets() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("lib.rs");
        let mut context = SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits {
                max_retained_bytes: 1 << 20,
                ..Default::default()
            },
        );
        let charged = |context: &SemanticQueryContext<'_>, guarded: usize, other: usize| {
            assert_eq!(context.guarded_paths_retained_bytes, guarded);
            assert_eq!(context.active_retained_bytes, guarded + other);
            assert!(
                context.active_reservation.bytes() >= guarded + other,
                "reservation {} undercharges guarded {guarded} + other {other}",
                context.active_reservation.bytes()
            );
        };
        let record_other = |account: &GuardedPathsResidentAccount<'_, '_>, bytes: usize| {
            assert!(
                account
                    .semantic
                    .borrow_mut()
                    .admit_active_retained_bytes(&file, bytes)
            );
        };
        let reset = |account: &GuardedPathsResidentAccount<'_, '_>| {
            account.semantic.borrow_mut().release_artifact_window();
        };

        // Reset with nothing resident.
        {
            let account = GuardedPathsResidentAccount::new(&mut context);
            record_other(&account, 512);
            charged(&account.semantic.borrow(), 0, 512);
            reset(&account);
            charged(&account.semantic.borrow(), 0, 0);
        }
        assert_eq!(context.active_reservation.bytes(), 0);

        // Admit, reset, release.
        {
            let account = GuardedPathsResidentAccount::new(&mut context);
            assert!(account.admit(2048));
            record_other(&account, 512);
            charged(&account.semantic.borrow(), 2048, 512);
            reset(&account);
            charged(&account.semantic.borrow(), 2048, 0);
            account.release(2048);
            charged(&account.semantic.borrow(), 0, 0);
        }
        assert_eq!(context.active_reservation.bytes(), 0);

        // Admit, release, reset.
        {
            let account = GuardedPathsResidentAccount::new(&mut context);
            assert!(account.admit(2048));
            record_other(&account, 512);
            account.release(2048);
            charged(&account.semantic.borrow(), 0, 512);
            reset(&account);
            charged(&account.semantic.borrow(), 0, 0);
        }
        assert_eq!(context.active_reservation.bytes(), 0);

        // Two admissions with a reset between them; the drop releases the rest.
        {
            let account = GuardedPathsResidentAccount::new(&mut context);
            assert!(account.admit(2048));
            reset(&account);
            charged(&account.semantic.borrow(), 2048, 0);
            assert!(account.admit(1024));
            record_other(&account, 256);
            charged(&account.semantic.borrow(), 3072, 256);
            reset(&account);
            charged(&account.semantic.borrow(), 3072, 0);
            account.release(1024);
            charged(&account.semantic.borrow(), 2048, 0);
        }
        charged(&context, 0, 0);
        assert_eq!(context.active_reservation.bytes(), 0);
    }

    #[derive(Debug, Default)]
    struct CountingEvictor(std::sync::atomic::AtomicUsize);

    impl brokk_bifrost_core::execution_memory_budget::MemoryPressureEvictor for CountingEvictor {
        fn evict(&self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// An optional admission that execution memory refuses is silent, holds
    /// nothing and invokes no eviction callback; the same refusal of a
    /// required admission reports it and does evict.
    #[test]
    fn guarded_paths_optional_refusal_is_silent_and_holds_nothing() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut context = SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits {
                max_retained_bytes: 1 << 20,
                ..Default::default()
            },
        );
        let budget = ExecutionMemoryBudget::new(2500, None);
        let evictor = Arc::new(CountingEvictor::default());
        let weak: std::sync::Weak<
            dyn brokk_bifrost_core::execution_memory_budget::MemoryPressureEvictor,
        > = Arc::downgrade(&evictor) as _;
        budget.register_evictor(weak);
        context.active_reservation = MemoryReservation::new(budget.clone());
        context.memory_budget = budget;
        let evictions = || evictor.0.load(std::sync::atomic::Ordering::SeqCst);
        let account = GuardedPathsResidentAccount::new(&mut context);
        assert!(account.admit(2000));
        let held = |account: &GuardedPathsResidentAccount<'_, '_>| {
            let semantic = account.semantic.borrow();
            assert_eq!(semantic.guarded_paths_retained_bytes, 2000);
            assert_eq!(semantic.active_retained_bytes, 2000);
            assert_eq!(semantic.active_reservation.bytes(), 2000);
        };
        held(&account);

        assert!(!account.try_admit_using(&mut account.semantic.borrow_mut(), 1000));
        {
            let semantic = account.semantic.borrow();
            assert!(!semantic.budget_exhausted);
            assert!(
                semantic.diagnostics.is_empty(),
                "{:?}",
                semantic.diagnostics
            );
        }
        assert_eq!(evictions(), 0, "an optional refusal must not evict");
        held(&account);

        assert!(!account.admit(1000));
        {
            let semantic = account.semantic.borrow();
            assert!(semantic.budget_exhausted);
            assert!(!semantic.diagnostics.is_empty());
        }
        assert!(evictions() > 0, "a required refusal evicts before refusing");
        held(&account);
    }

    /// A file window can inherit a lease cap below the query's retained limit.
    /// Guarded-paths admissions that pass the query-level checks but exceed the
    /// window's headroom must refuse locally, never panic, and leave the window
    /// and the query able to admit later smaller allocations.
    #[test]
    #[hardwon("#16161: a capped file window refusal panicked in the resident record step")]
    fn guarded_paths_admission_refuses_beyond_a_capped_window_without_panicking() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut context = SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits {
                max_retained_bytes: 1 << 20,
                ..Default::default()
            },
        );
        context.open_capped_artifact_window_for_test(256);
        let account = GuardedPathsResidentAccount::new(&mut context);
        assert!(account.admit(100));
        let local_refusal_leaves_no_trace = |account: &GuardedPathsResidentAccount<'_, '_>| {
            let semantic = account.semantic.borrow();
            assert!(!semantic.budget_exhausted);
            assert!(
                semantic.diagnostics.is_empty(),
                "{:?}",
                semantic.diagnostics
            );
            assert_eq!(
                semantic.artifact_window.as_ref().unwrap().overflow(),
                None,
                "a local refusal must not latch the window"
            );
            assert_eq!(semantic.guarded_paths_retained_bytes, 100);
            assert_eq!(semantic.active_retained_bytes, 100);
            assert_eq!(semantic.active_reservation.bytes(), 100);
        };
        local_refusal_leaves_no_trace(&account);

        // Optional and required refusals are both local and silent.
        assert!(!account.try_admit_using(&mut account.semantic.borrow_mut(), 500));
        local_refusal_leaves_no_trace(&account);
        assert!(!account.admit(500));
        local_refusal_leaves_no_trace(&account);

        // The window still has its exact remaining headroom, for both kinds.
        assert!(account.try_admit_using(&mut account.semantic.borrow_mut(), 78));
        assert!(account.admit(78));
        account.release(156);
        local_refusal_leaves_no_trace(&account);
    }

    /// One event's refusal under a window cap must not taint its siblings, in
    /// either order: the refused event rolls back and the next still fits.
    #[test]
    #[hardwon("#16161: a latched window refusal starved every later sibling event")]
    fn guarded_paths_window_refusal_isolates_sibling_events_in_either_order() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file("lib.rs", "fn f() {}")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        for refused_first in [true, false] {
            let mut context = SemanticQueryContext::new(
                &workspace,
                None,
                CodeQuerySemanticLimits {
                    max_retained_bytes: 1 << 20,
                    ..Default::default()
                },
            );
            context.open_capped_artifact_window_for_test(256);
            let account = GuardedPathsResidentAccount::new(&mut context);
            let admit_clean = || {
                assert!(account.admit(200));
                account.release(200);
            };
            if !refused_first {
                admit_clean();
            }
            assert!(!account.admit(300), "event A exceeds the window cap");
            admit_clean();
            assert!(!account.admit(300), "refusal is repeatable, not sticky");
            admit_clean();
            let semantic = account.semantic.borrow();
            assert!(!semantic.budget_exhausted);
            assert!(semantic.diagnostics.is_empty());
            assert_eq!(semantic.artifact_window.as_ref().unwrap().overflow(), None);
            assert_eq!(semantic.active_reservation.bytes(), 0);
        }
    }

    #[test]
    fn guarded_paths_account_survives_cross_file_release() {
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "a.rs",
                "fn a() {}
",
            )
            .file(
                "b.rs",
                "fn b() {}
",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let starting = context.physical_retained_bytes();
        {
            let account = GuardedPathsResidentAccount::new(&mut context);
            assert!(account.admit(2048));
            account
                .semantic
                .borrow_mut()
                .release_unreferenced_artifacts();
            assert_eq!(account.semantic.borrow().active_retained_bytes, 2048);
            assert!(account.admit(1024));
            account
                .semantic
                .borrow_mut()
                .release_unreferenced_artifacts();
            assert_eq!(account.semantic.borrow().active_retained_bytes, 3072);
        }
        assert_eq!(context.physical_retained_bytes(), starting);
    }

    #[test]
    #[hardwon("#15246: semantic completeness attribution must survive both cache-hit scopes")]
    fn semantic_diagnostics_deduplicate_by_actual_file_attribution() {
        let project = InlineTestProject::with_language(Language::Java)
            .file("Subject.java", "class Subject {}")
            .build();
        let workspace =
            project.workspace_analyzer(brokk_bifrost_analysis::test_support::no_host_jdk_config());
        let file = project.file("Subject.java");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let path = super::super::attributed_rows_path(&file);
        assert_eq!(path.as_deref(), Some("Subject.java"));

        for file_local_completeness in [true, false, true, false] {
            context.record_diagnostic(
                (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Content,
                ),
                CodeQueryDiagnosticImpact::Incomplete,
                &file,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("partial content"),
                Vec::new(),
                SemanticDiagnosticScope::File {
                    withholds_file_only: file_local_completeness,
                },
            );
        }
        assert_eq!(context.reporting.reported.len(), 2);
        assert_eq!(context.diagnostics[0].withheld_rows_path, path);
        assert_eq!(context.diagnostics[1].withheld_rows_path, None);

        context.record_diagnostic(
            (
                CodeQueryDiagnosticCode::SemanticBudgetExhausted,
                Incompleteness::Operational(DerivationExecutionCause::Budget),
            ),
            CodeQueryDiagnosticImpact::Incomplete,
            &file,
            brokk_bifrost_core::bounded_output::BoundedProse::fixed("budget exhausted"),
            Vec::new(),
            SemanticDiagnosticScope::File {
                withholds_file_only: true,
            },
        );
        assert_eq!(context.diagnostics[2].withheld_rows_path, None);

        let unsupported = SemanticOutcome::<()>::Unsupported {
            capability: SemanticCapability::Procedures,
            partial: None,
            work: SemanticWork::default(),
        };
        assert!(
            context
                .report_incomplete_outcome(&unsupported, &file, "artifact", true)
                .is_some()
        );
        assert_eq!(
            context.diagnostics[3].code,
            CodeQueryDiagnosticCode::SemanticCapabilityUnsupported
        );
        assert_eq!(context.diagnostics[3].withheld_rows_path, None);
    }

    #[test]
    #[hardwon("#13901: a prior row refusal replaced the current source admission diagnostic")]
    fn source_admission_diagnostic_preserves_current_cause_after_an_earlier_row_refusal() {
        use brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause;
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut context = SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits {
                max_source_bytes: 1,
                ..Default::default()
            },
        );
        let old = context
            .budget
            .check_admission(SemanticWork {
                program_points: context.budget.limits().program_points + 1,
                ..SemanticWork::default()
            })
            .expect_err("an earlier operation refused rows");
        let cancellation = CancellationToken::default();
        let mut capture_budget = SemanticBudget::default();
        let (rows, observed) = SemanticRequest::new(&mut capture_budget, &cancellation)
            .judged_with_refusal(|_| context.procedure_references(&file));
        assert!(rows.value.is_empty());
        assert_eq!(
            rows.reuse,
            ReuseVerdict::ExecutionDependent(ExecutionCause::BudgetRefusal)
        );
        let exceeded = observed.expect("this inventory refused source").exceeded;
        assert_eq!(exceeded.dimension(), SemanticBudgetDimension::SourceBytes);
        assert_eq!(exceeded.limit(), 1);
        assert_eq!(exceeded.attempted(), 2);
        assert_eq!(context.budget.first_refusal().unwrap().exceeded, old);
        assert_eq!(context.budget.refusal_count(), 2);
        assert!(context.budget_exhausted);
        assert_eq!(context.diagnostics.len(), 1);
        let diagnostic = &context.diagnostics[0];
        assert_eq!(
            diagnostic.code,
            CodeQueryDiagnosticCode::SemanticBudgetExhausted
        );
        assert_eq!(diagnostic.impact, CodeQueryDiagnosticImpact::Incomplete);
        assert_eq!(
            diagnostic.incompleteness,
            Incompleteness::Operational(DerivationExecutionCause::Budget)
        );
        assert_eq!(diagnostic.message.as_str(), exceeded.to_string());
    }

    #[test]
    #[hardwon(
        "#11532: an unavailable ownership refinement must preserve master's base pointer findings"
    )]
    fn ownership_omission_preserves_base_pointer_findings() {
        const SOURCE: &str = r#"fn subject() {
            let owner: Box<u8> = Box::new(7u8);
            let p = Box::into_raw(owner);
            { println!("hello"); }
            let rebuilt = unsafe { Box::from_raw(p) };
            let _ = unsafe { core::ptr::read(p) };
            drop(rebuilt);
        }"#;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='ownership_omission'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", SOURCE)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut context = SemanticQueryContext::new(
            &workspace,
            Some(&cancellation),
            CodeQuerySemanticLimits::default(),
        );
        let (artifact, source, quality) = context.materialize(&file).expect("base artifact");
        let base = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("subject")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        assert!(
            !base.semantics().pointer_origins().is_empty(),
            "allocator is outside the guarded inner block"
        );
        let mut baseline_budget = context.budget.clone();
        let baseline = super::super::rust_pointer_safety::analyze(
            &workspace,
            &base,
            SemanticModelInput::ModelFree,
            None,
            &mut baseline_budget,
            context.value_flow_limits.solver_work,
            context.limits.max_retained_bytes,
            false,
            &cancellation,
        )
        .expect("master's base pointer analysis");
        assert!(
            !baseline.rows.is_empty(),
            "the control must contain an independently proven base finding; reasons={:?}, origins={:?}, aliases={:?}, invalidations={:?}, accesses={:?}",
            baseline.reasons,
            base.semantics().pointer_origins(),
            base.semantics().pointer_aliases(),
            base.semantics().pointer_invalidations(),
            base.semantics().pointer_accesses()
        );
        let expected = baseline
            .rows
            .iter()
            .map(|finding| serde_json::to_vec(&finding.row).unwrap())
            .collect::<Vec<_>>();
        let procedure = SemanticProcedureValue {
            handle: base.clone(),
            file: file.clone(),
            source,
            quality,
        };
        let actual = context.rust_pointer_findings(&procedure);
        let actual = actual
            .iter()
            .map(|finding| serde_json::to_vec(&finding.row).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            actual, expected,
            "an unknown audit adds an omission, not a finding suppression"
        );
        assert!(context.take_diagnostics().iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("ownership acquisition is unknown")
        }));
        assert!(base.semantics().candidate_macro_alternate().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#15452: rust_pointer_findings threads the active RQL artifact-window collector so newly selected guarded alternates enter physical_retained_bytes and skips guard compilation when no root snapshot mounts"
    )]
    fn rust_pointer_findings_records_selected_alternate_in_active_artifact_window() {
        const SOURCE: &str = r#"fn operand() -> i32 { 7 }
        fn subject() {
            let owner: Box<u8> = Box::new(7u8);
            let p = Box::into_raw(owner);
            { log::info!("{}", operand()); }
            let rebuilt = unsafe { Box::from_raw(p) };
            drop(rebuilt);
            let _ = unsafe { core::ptr::read(p) };
        }"#;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='pointer_window'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nlog = \"0.4\"\n",
            )
            .file("src/lib.rs", SOURCE)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
        let cancellation = CancellationToken::default();
        let mut context = SemanticQueryContext::new(
            &workspace,
            Some(&cancellation),
            CodeQuerySemanticLimits::default(),
        );
        // Opening a file window and materializing leases ONLY the native Base
        // artifact inside `context.artifact_window`.
        context.start_artifact_window(file.clone());
        let (artifact, source, quality) = context.materialize(&file).expect("base artifact");
        assert!(
            context.artifact_window.is_some(),
            "materialize must open the active RQL artifact window"
        );
        let base = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("subject")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("subject procedure");
        assert_eq!(
            base.interpretation(),
            crate::analyzer::semantic::ProcedureInterpretation::Base
        );
        let before_window_bytes = context
            .artifact_window
            .as_ref()
            .expect("active window")
            .retained_bytes();
        let before_physical_bytes = context.physical_retained_bytes();

        // Confirm `discover_pointer_closure` actually selects a distinct
        // CandidateAlternate on this fixture, and that `rust_pointer_findings`
        // threads the active artifact-window collector so the alternate is
        // recorded in `physical_retained_bytes`.
        let procedure = SemanticProcedureValue {
            handle: base.clone(),
            file: file.clone(),
            source: source.clone(),
            quality: quality.clone(),
        };
        let rows = context.rust_pointer_findings(&procedure);
        let after_window_bytes = context
            .artifact_window
            .as_ref()
            .expect("active window")
            .retained_bytes();
        let after_physical_bytes = context.physical_retained_bytes();
        assert!(
            !rows.is_empty(),
            "guarded alternate pointer fixture must still emit findings (before_win={before_window_bytes}, after_win={after_window_bytes}, before_phys={before_physical_bytes}, after_phys={after_physical_bytes}, diagnostics={:?})",
            context.take_diagnostics()
        );
        assert!(
            after_window_bytes > before_window_bytes,
            "newly selected guarded alternate must be registered in the active RQL artifact window (before={before_window_bytes}, after={after_window_bytes})"
        );
        assert!(
            after_physical_bytes > before_physical_bytes,
            "physical_retained_bytes must grow when rust_pointer_findings retains a newly selected alternate (before={before_physical_bytes}, after={after_physical_bytes})"
        );
        assert!(
            context.peak_retained_bytes >= after_physical_bytes,
            "peak_retained_bytes must cover physical_retained_bytes + active closure retention"
        );

        // Verify that when max_retained_bytes fits the base artifact but cannot
        // hold the frozen ownership table (or newly selected alternate),
        // rust_pointer_findings reports SemanticBudgetExhausted rather than
        // returning findings with a zeroed source allowance.
        let mut tight_ctx = SemanticQueryContext::new(
            &workspace,
            Some(&cancellation),
            CodeQuerySemanticLimits::default(),
        );
        tight_ctx.start_artifact_window(file.clone());
        let (_, tight_source, tight_quality) = tight_ctx.materialize(&file).expect("base fits");
        tight_ctx.limits.max_retained_bytes =
            tight_ctx.physical_retained_bytes().saturating_add(16);
        let tight_rows = tight_ctx.rust_pointer_findings(&SemanticProcedureValue {
            handle: base.clone(),
            file: file.clone(),
            source: tight_source,
            quality: tight_quality,
        });
        assert!(tight_rows.is_empty());
        assert!(
            tight_ctx
                .take_diagnostics()
                .iter()
                .any(|d| d.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted),
            "oversized alternate/table must report SemanticBudgetExhausted"
        );

        // Also verify that when Phase 1 stops with no root snapshot, optional
        // guard compilation is skipped cleanly and Operational(Budget) is reported.
        let mut tiny_ctx = SemanticQueryContext::new(
            &workspace,
            Some(&cancellation),
            CodeQuerySemanticLimits::default(),
        );
        tiny_ctx.budget =
            SemanticBudget::new(SemanticBudget::uniform(1).unwrap().limits()).unwrap();
        let tiny_rows = tiny_ctx.rust_pointer_findings(&SemanticProcedureValue {
            handle: base,
            file,
            source,
            quality,
        });
        assert!(tiny_rows.is_empty());
        let diagnostics = tiny_ctx.take_diagnostics();
        assert!(
            diagnostics.iter().any(|d| {
                d.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && d.incompleteness
                        == Incompleteness::Operational(
                            brokk_bifrost_rql::DiagnosticExecutionCause::Budget,
                        )
            }),
            "no-root budget stop must report Operational(Budget): {diagnostics:#?}"
        );
        assert!(
            !diagnostics
                .iter()
                .any(|d| d.message.contains("guard binding failed")),
            "no-root path must skip guard compilation: {diagnostics:#?}"
        );
    }

    #[test]
    #[hardwon("#16193: procedure selection discarded the semantic budget dimension and charge")]
    fn procedure_selection_reports_typed_budget_refusals() {
        use crate::analyzer::semantic::{SemanticBudgetDimension, SemanticWork};
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def run():\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = ProjectFile::new(project.root().to_path_buf(), "main.py");
        for ownership in [false, true] {
            let mut context =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            let (artifact, _, _) = context.materialize(&file).expect("fixture artifact");
            let base = artifact
                .procedure_handle(artifact.procedures()[0].id())
                .expect("procedure");
            let refusal =
                || SemanticBudgetExceeded::new(SemanticBudgetDimension::NestedEntries, 7, 9);
            if ownership {
                assert!(
                    context
                        .select_ownership_procedure_with(&file, base, |_, _, _| Ok(
                            SemanticOutcome::ExceededBudget {
                                partial: None,
                                exceeded: refusal(),
                                work: SemanticWork::default(),
                            }
                        ))
                        .is_none()
                );
            } else {
                assert_eq!(
                    context
                        .select_procedure_using(&file, base, |_, _, _| Ok(
                            SemanticOutcome::ExceededBudget {
                                partial: None,
                                exceeded: refusal(),
                                work: SemanticWork::default(),
                            }
                        ))
                        .err(),
                    Some(Incompleteness::Operational(
                        DerivationExecutionCause::Budget
                    ))
                );
            }
            assert!(context.budget_exhausted);
            let diagnostics = context.take_diagnostics();
            let diagnostic = diagnostics
                .iter()
                .find(|d| d.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted)
                .expect("budget diagnostic");
            assert_eq!(
                diagnostic.incompleteness,
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            );
            let root = &diagnostic.exhausted_roots[0];
            assert_eq!(root.lane, "semantic/nested_entries");
            let charge = root.charge.as_ref().expect("charge");
            assert_eq!((charge.limit, charge.attempted), (7, 9));
            assert!(diagnostic.message.contains("procedure selection"));
        }
    }

    #[test]
    #[hardwon("#23691: unknown procedure selection hid an operational proof stop")]
    fn unknown_procedure_selection_preserves_only_its_own_stop() {
        use crate::analyzer::{AnalyzerQueryScope, QueryReadIncomplete};
        use brokk_bifrost_core::analyzer::query_read_incomplete::{ProofStop, ProviderProofStop};

        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def run():\n    pass\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let file = project.file("main.py");
        let (artifact, _, _) = context.materialize(&file).expect("fixture artifact");
        let base = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .expect("procedure");
        let outer = AnalyzerQueryScope::capturing_read_incompleteness(workspace.analyzer());
        let stop = QueryReadIncomplete::ProofStopped {
            stop: ProofStop::Provider(
                ProviderProofStop::ExecutableAcquisitionInputsChangedDuringReceiptVerification,
            ),
            scope: QueryReadIncomplete::GLOBAL_STOP,
        };
        for (reason, expected) in [
            (
                Some(stop.clone()),
                Incompleteness::Operational(DerivationExecutionCause::Provider),
            ),
            (None, Incompleteness::Content),
        ] {
            let selected =
                context.select_procedure_using(&file, base.clone(), |workspace, _, _| {
                    if let Some(reason) = reason {
                        workspace.analyzer().record_query_incomplete(reason);
                    }
                    Ok(SemanticOutcome::Unknown {
                        partial: None,
                        work: SemanticWork::default(),
                    })
                });
            assert_eq!(selected.err(), Some(expected));
        }
        assert!(outer.captured_read_incompleteness().contains(&stop));
    }

    #[test]
    fn code_query_candidate_selection_keeps_executable_locators_and_wire_ids_scoped() {
        const SOURCE: &str =
            "fn operand() -> i32 { 7 }\nfn target() { log::info!(\"{}\", operand()); }\n";
        for (dependency, alternate) in [
            ("log = \"0.4\"", true),
            ("log = { package = \"other\", version = \"0.4\" }", false),
        ] {
            let manifest = format!(
                "[package]\nname='selection_query'\nversion='0.1.0'\nedition='2021'\n[dependencies]\n{dependency}\n"
            );
            let project = InlineTestProject::with_language(Language::Rust)
                .file("Cargo.toml", &manifest)
                .file("src/lib.rs", SOURCE)
                .build();
            let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
            crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
            let file = ProjectFile::new(project.root().to_path_buf(), "src/lib.rs");
            let mut context =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            let (artifact, _, _) = context.materialize(&file).expect("fixture artifact");
            let base = artifact
                .procedures()
                .iter()
                .find(|procedure| !procedure.call_sites().is_empty())
                .and_then(|procedure| artifact.procedure_handle(procedure.id()))
                .expect("candidate body");
            let selected = context
                .select_procedure(&file, base.clone())
                .expect("owner selection");
            assert_eq!(
                selected.durable_key().2
                    == crate::analyzer::semantic::ProcedureInterpretation::CandidateAlternate,
                alternate
            );
            let old_procedure =
                crate::analyzer::semantic::SemanticProcedureReference::public_digest_for(
                    base.artifact().key(),
                    base.semantics().locator(),
                )
                .to_string();
            assert_eq!(procedure_wire_id(&base), old_procedure);
            let base_call = base
                .call_site_handle(base.semantics().call_sites()[0].id)
                .expect("base call");
            let selected_call = selected
                .call_site_handle(base_call.id())
                .expect("same dense ID");
            let mut old_call = semantic_wire_digest(base.artifact(), b"call_site");
            push_locator(&mut old_call, base.semantics().locator());
            let call = base.semantics().call_site(base_call.id()).unwrap();
            push_locator(
                &mut old_call,
                &base
                    .semantics()
                    .source_mapping(call.source)
                    .unwrap()
                    .locator,
            );
            old_call.push(&call.id.get().to_le_bytes());
            assert_eq!(call_site_wire_id(&base_call), old_call.finish().to_string());
            assert_eq!(
                call_site_wire_id(&base_call) != call_site_wire_id(&selected_call),
                alternate
            );
            assert_eq!(
                procedure_wire_id(&base) != procedure_wire_id(&selected),
                alternate
            );
            for call in selected.semantics().call_sites() {
                let handle = selected.call_site_handle(call.id).unwrap();
                assert!(handle.durable_locator().validate_owner(&selected).is_ok());
                for value in &call.arguments {
                    let value = selected.value_handle(value.value).unwrap();
                    assert!(value.durable_locator().validate_owner(&selected).is_ok());
                }
            }
            let query = crate::CodeQuery::from_json(&serde_json::json!({
                "schema_version": 1,
                "match": {"kind": "call", "callee": {"name": "operand"}},
                "steps": [{"op": "call_shape"}, {"op": "call_results"}]
            }))
            .expect("real query");
            let result = crate::execute_workspace(
                &workspace,
                &brokk_bifrost_flow::FlowWorkspaceState::new(),
                &query,
            );
            let rendered = serde_json::to_value(&result).expect("query rows serialize");
            assert_eq!(
                rendered["results"][0]["range"]["start_column"],
                if alternate { 32 } else { 15 }
            );
            assert_eq!(
                rendered["results"][0]["procedure_id"],
                procedure_wire_id(&selected),
                "{result:?}"
            );
        }
    }

    #[test]
    #[hardwon(
        "4633704f899f: exact source lookup selected guarded bodies in unrelated Rust procedures"
    )]
    fn range_local_source_dispatch_and_rql_call_lookup_skip_unrelated_guarded_bodies() {
        use crate::analyzer::i_analyzer::QueryReadReceipt;
        use crate::analyzer::semantic::{ProcedureInterpretation, WorkspaceIcfgProvider};
        use brokk_bifrost_analysis::analyzer::semantic::service::measure_candidate_selections;

        const SOURCE: &str = r#"
fn helper() {}
fn operand() -> u8 { 1 }
fn target_fn() { helper(); }
fn other_fn(x: u8) -> bool { matches!(x, 1) }
fn guarded() { log::info!("{}", operand()); }
fn outer() {
    let _ = matches!(1u8, 1);
    let _closure = || helper();
    fn inner() { helper(); }
}
fn macro_closure() { let _ = matches!(|| helper(), _); }
"#;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='range_local'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nlog='0.4'\n",
            )
            .file("src/lib.rs", SOURCE)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let analyzer = workspace.analyzer();
        let _scope = crate::analyzer::AnalyzerQueryScope::new(analyzer);
        let file = project.file("src/lib.rs");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, _, _) = context.materialize(&file).expect("base artifact");
        let provider = WorkspaceIcfgProvider::new(&workspace);
        let mut session = provider
            .oracle()
            .prepare_source_dispatch_session_in_artifact(SemanticOutcome::Complete {
                value: Arc::clone(&artifact),
                work: SemanticWork::default(),
            });
        let mut budget = SemanticBudget::default();
        let token = CancellationToken::new();
        let mut request = SemanticRequest::new(&mut budget, &token);
        let unrelated = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("other_fn")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .expect("unrelated candidate owner");
        let (control, selections) = measure_candidate_selections(|| {
            workspace.selected_procedure_handle(&unrelated, &mut request)
        });
        assert!(
            control
                .expect("control selects")
                .available_value()
                .is_some()
        );
        assert_eq!(
            selections, 1,
            "selecting the unrelated body would enter admission"
        );

        for (line, call, alternate) in [
            ("fn target_fn()", "helper()", false),
            ("fn guarded()", "operand()", true),
            ("let _closure", "helper()", false),
            ("fn inner()", "helper()", false),
        ] {
            let line_start = SOURCE.find(line).unwrap();
            let start_byte = line_start + SOURCE[line_start..].find(call).unwrap();
            let row = SOURCE[..start_byte].lines().count() - 1;
            let range = crate::analyzer::Range {
                start_byte,
                end_byte: start_byte + call.len(),
                start_line: row,
                end_line: row,
            };
            let (dispatch, selections) =
                measure_candidate_selections(|| session.resolve_at_source(range, &mut request));
            assert_eq!(selections, usize::from(alternate), "{line}");
            let dispatch = dispatch.expect("prepared dispatch");
            let observation = &dispatch.available_value().expect(line).observations()[0];
            assert_eq!(
                observation.call().procedure().interpretation()
                    == ProcedureInterpretation::CandidateAlternate,
                alternate,
                "{line}",
            );
            assert!(
                dispatch
                    .available_value()
                    .unwrap()
                    .target_candidates()
                    .next()
                    .is_some(),
                "{line}"
            );

            let ((answer, _), selections) = measure_candidate_selections(|| {
                context.dispatch_at_source_with_cause(&file, range)
            });
            assert_eq!(selections, usize::from(alternate), "{line}");
            assert_eq!(answer.call_site_count, 1, "{line}");

            let (identity, selections) =
                measure_candidate_selections(|| context.call_site_identity_at_source(&file, range));
            assert_eq!(selections, usize::from(alternate), "{line}");
            let identity = identity.expect(line);
            let traversed = context.traversal_steps;
            let (hit_identity, selections) =
                measure_candidate_selections(|| context.call_site_identity_at_source(&file, range));
            assert_eq!(selections, usize::from(alternate), "{line}");
            assert_eq!(hit_identity.as_ref(), Some(&identity));
            assert_eq!(
                traversed, context.traversal_steps,
                "a hit reuses the range's index"
            );

            if alternate {
                let base = observation.call().procedure().base_interpretation();
                let mut selection = || {
                    QueryReadReceipt::capture(analyzer, || {
                        workspace
                            .selected_procedure_handle(&base, &mut request)
                            .expect("candidate selection replays its reads")
                    })
                };
                let (_, first) = selection();
                let (_, hit) = selection();
                let (_, empty) = QueryReadReceipt::capture(analyzer, || ());
                assert_ne!(first.digest(), empty.digest());
                assert_eq!(first.digest(), hit.digest());
            }

            let (exact, _) = context
                .exact_call_site_at_source(&file, range, artifact.key().revision().content())
                .expect(line);
            assert_eq!(identity.0, call_site_wire_id(&exact));
            assert_eq!(identity.0, call_site_wire_id(observation.call()));
        }
    }

    #[test]
    #[hardwon(
        "e3c184c01f42: range-local source-call indexes duplicated outer call rows for every closure"
    )]
    fn source_call_indexes_share_outer_rows_across_overlapping_closures() {
        const SOURCE: &str = r#"
fn helper() {}
fn outer() {
    helper();
    helper();
    let closure_1 = || helper();
    let closure_2 = || helper();
    let closure_3 = || helper();
    closure_1();
    closure_2();
    closure_3();
    helper();
}
"#;
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='overlapping_closures'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", SOURCE)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = project.file("src/lib.rs");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, _, _) = context.materialize(&file).expect("base artifact");
        let outer = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("outer")
            })
            .expect("outer procedure");
        let outer_count = outer.call_sites().len();
        assert!(outer_count > 1);
        let outer_bytes = SemanticSourceCallIndex::reservation_bytes(outer_count).unwrap();
        let closure_bytes = SemanticSourceCallIndex::reservation_bytes(1).unwrap();
        let baseline_bytes = context.physical_retained_bytes();
        let mut expected_ids = HashSet::from_iter([outer.id()]);
        for (index, prefix) in [
            "let closure_1 = || ",
            "let closure_2 = || ",
            "let closure_3 = || ",
        ]
        .into_iter()
        .enumerate()
        {
            let start_byte = SOURCE.find(prefix).unwrap() + prefix.len();
            let row = SOURCE[..start_byte].lines().count() - 1;
            let range = crate::analyzer::Range {
                start_byte,
                end_byte: start_byte + "helper()".len(),
                start_line: row,
                end_line: row,
            };
            let ids = artifact.source_call_candidate_procedures(range, true);
            assert_eq!(ids.len(), 2, "{prefix}");
            assert!(ids.contains(&outer.id()), "{prefix}");
            let closure = ids.into_iter().find(|&id| id != outer.id()).unwrap();
            assert!(expected_ids.insert(closure), "{prefix}");

            let steps_before = context.traversal_steps;
            assert!(context.call_site_identity_at_source(&file, range).is_some());
            let outer_steps = if index == 0 { 1 + outer_count } else { 0 };
            assert_eq!(context.traversal_steps - steps_before, outer_steps + 2);
            context
                .source_call_indexes
                .read(&memo_attribution(workspace.analyzer()), |indexes| {
                    let indexed_ids = indexes
                        .iter()
                        .map(|((indexed_file, id), index)| {
                            assert_eq!(indexed_file, &file);
                            let expected_calls = if *id == outer.id() { outer_count } else { 1 };
                            assert_eq!(index.as_ref().unwrap().candidates.len(), expected_calls);
                            *id
                        })
                        .collect::<HashSet<_>>();
                    assert_eq!(indexed_ids, expected_ids);
                });
            assert_eq!(
                context.physical_retained_bytes() - baseline_bytes,
                outer_bytes + (index + 1) * closure_bytes
            );
        }
    }

    #[test]
    #[hardwon("#17939: deterministic incomplete dispatch remains content, not a provider failure")]
    fn selected_dispatch_content_incomplete_remains_content() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            selected_definition_fault_calls, with_selected_definition_content,
        };
        let source = "fn g() {} fn probe() { g(); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let start_byte = source.rfind("g()").unwrap();
        let range = crate::analyzer::Range {
            start_byte,
            end_byte: start_byte + 3,
            start_line: 0,
            end_line: 0,
        };
        let file = project.file("src/lib.rs");
        with_selected_definition_content(|| {
            let (_, cause) = context.dispatch_at_source_with_cause(&file, range);
            assert!(
                selected_definition_fault_calls() > 0,
                "selected lookup must run"
            );
            assert_eq!(cause, Incompleteness::Content);
            assert!(context.reuse().is_content());
        });
    }

    #[test]
    #[hardwon(
        "#17939: cancelled selected dispatch stays cancelled when its partial coverage is truncated"
    )]
    fn selected_dispatch_cancelled_truncated_is_cancelled_and_not_reused() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            selected_definition_fault_calls, with_selected_definition_cancelled_truncated,
        };
        let source = "fn g() {} fn probe() { g(); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let start_byte = source.rfind("g()").unwrap();
        let range = crate::analyzer::Range {
            start_byte,
            end_byte: start_byte + 3,
            start_line: 0,
            end_line: 0,
        };
        let file = project.file("src/lib.rs");
        with_selected_definition_cancelled_truncated(|| {
            let (answer, cause) = context.dispatch_at_source_with_cause(&file, range);
            let count = selected_definition_fault_calls();
            assert!(count > 0, "selected lookup must run");
            assert_eq!(answer.coverage, CandidateCoverage::Truncated);
            assert_eq!(
                cause,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            );
            assert!(!context.reuse().is_content());
            let (_, repeated) = context.dispatch_at_source_with_cause(&file, range);
            assert!(
                selected_definition_fault_calls() > count,
                "cancelled dispatch must not be reused"
            );
            assert_eq!(
                repeated,
                Incompleteness::Operational(DerivationExecutionCause::Cancelled)
            );
        });
    }

    #[test]
    #[hardwon("#17939: range budget exhaustion outranks a retained provider dispatch stop")]
    fn selected_dispatch_range_budget_outranks_retained_provider_stop() {
        use crate::analyzer::semantic::SemanticWork;
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            selected_definition_fault_calls, with_selected_definition_fault,
        };
        let source = "fn g() {} fn h() {} fn probe() { g(); h(); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let file = project.file("src/lib.rs");
        let (artifact, _, _) = context.materialize(&file).unwrap();
        let start_byte = source.rfind("g();").unwrap();
        let range = crate::analyzer::Range {
            start_byte,
            end_byte: start_byte + 3,
            start_line: 0,
            end_line: 0,
        };
        with_selected_definition_fault(true, || {
            let outcome = context
                .begin_prepared_dispatch_at_source(
                    &file,
                    SemanticOutcome::Complete {
                        value: artifact.clone(),
                        work: SemanticWork::default(),
                    },
                    range,
                    false,
                )
                .unwrap();
            assert!(selected_definition_fault_calls() > 0);
            let partial = outcome
                .available_value()
                .expect("first call retained")
                .clone();
            assert!(
                !partial.observations().is_empty(),
                "first call must resolve"
            );
            assert_eq!(
                source_dispatch_execution_cause(&partial),
                Some(DerivationExecutionCause::Provider)
            );
            // The next call has a deliberately tiny real semantic allowance.
            context.take_diagnostics();
            context.budget = SemanticBudget::uniform(1).unwrap();
            let second_start = source.rfind("h();").unwrap();
            let second_range = crate::analyzer::Range {
                start_byte: second_start,
                end_byte: second_start + 3,
                start_line: 0,
                end_line: 0,
            };
            let second = context
                .begin_prepared_dispatch_at_source(
                    &file,
                    SemanticOutcome::Complete {
                        value: artifact,
                        work: SemanticWork::default(),
                    },
                    second_range,
                    false,
                )
                .unwrap();
            let SemanticOutcome::ExceededBudget { exceeded, work, .. } = second else {
                panic!("second call must exhaust its allowance: {second:?}");
            };
            let expected_limit = exceeded.to_string();
            // The enclosing range retains the first observation when its second stops.
            let stopped = SemanticOutcome::ExceededBudget {
                partial: Some(partial),
                exceeded,
                work,
            };
            let (_, cause) = context.project_source_dispatch(&file, stopped);
            assert_eq!(
                cause,
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            );
            assert!(context.work().budget_exhausted);
            let diagnostics = context.take_diagnostics();
            let budget_diagnostics: Vec<_> = diagnostics
                .iter()
                .filter(|d| d.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted)
                .collect();
            assert_eq!(budget_diagnostics.len(), 1, "{diagnostics:?}");
            assert_eq!(
                budget_diagnostics[0].incompleteness,
                Incompleteness::Operational(DerivationExecutionCause::Budget)
            );
            assert_eq!(budget_diagnostics[0].message.as_str(), expected_limit);
        });
    }

    #[test]
    #[hardwon("#17939: callback dispatch retains provider failures and refuses reuse")]
    fn callback_dispatch_provider_boundary_is_operational_and_not_reusable() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            selected_definition_fault_calls, with_selected_definition_fault,
        };
        let source = "fn g<F: FnOnce()>(f: F) { f(); } fn probe() { g(|| {}); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", source)
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let file = project.file("src/lib.rs");
        let (artifact, source, quality) = context.materialize(&file).unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| p.locator().declaration().last_segment_name() == Some("probe"))
            .and_then(|p| artifact.procedure_handle(p.id()))
            .unwrap();
        let caller = SemanticProcedureValue {
            handle: procedure,
            file,
            source,
            quality,
        };
        with_selected_definition_fault(true, || {
            context.callback_invocation_edges(&caller, 100);
            assert!(
                selected_definition_fault_calls() > 0,
                "callback dispatch must run the selected resolver"
            );
            assert!(!context.reuse().is_content());
            assert!(context.take_diagnostics().iter().any(|d| d.code
                == CodeQueryDiagnosticCode::SemanticProviderFailed
                && d.incompleteness
                    == Incompleteness::Operational(DerivationExecutionCause::Provider)));
        });
    }

    #[test]
    fn dispatch_file_operations_release_before_next_file() {
        let source = "mod other; fn first() {} fn second() {} fn third() {} fn caller() { first(); second(); third(); }\n";
        let other = "pub fn caller() { crate::first(); }\n";
        let project = InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='dispatch_lifetime'\nversion='0.1.0'\nedition='2024'\n",
            )
            .file("src/lib.rs", source)
            .file("src/other.rs", other)
            .build();
        let workspace = WorkspaceAnalyzer::build_ephemeral_footgun(
            project.project_dyn(),
            AnalyzerConfig {
                parallelism: Some(1),
                ..AnalyzerConfig::default()
            },
        )
        .expect("workspace");
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let parent = SemanticBudget::default();
        let execution = SemanticExecutionBudget::new(1);
        let mut context = continuation_context(
            &workspace,
            &parent,
            &execution,
            CodeQuerySemanticLimits::default(),
        );
        let range = |source: &str, call: &str| {
            let start_byte = source.rfind(call).expect("fixture call");
            crate::analyzer::Range {
                start_byte,
                end_byte: start_byte + call.len(),
                start_line: 0,
                end_line: 0,
            }
        };
        let first = project.file("src/lib.rs");
        let second = project.file("src/other.rs");
        context.dispatch_at_source_with_cause(&first, range(source, "first()"));
        assert!(context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                entries
                    .iter()
                    .any(|cached| cached.file == first && cached.session.has_definition_operation())
            }
        ));
        context.dispatch_at_source_with_cause(&second, range(other, "crate::first()"));
        assert!(context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                entries
                    .iter()
                    .filter(|cached| cached.file != second)
                    .all(|cached| !cached.session.has_definition_operation())
            }
        ));
        context.dispatch_at_source_with_cause(&first, range(source, "second()"));
        assert!(context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                entries
                    .iter()
                    .any(|cached| cached.file == first && cached.session.has_definition_operation())
            }
        ));
        context.release_definition_operations();
        assert!(context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                entries
                    .iter()
                    .all(|cached| !cached.session.has_definition_operation())
            }
        ));
    }

    #[test]
    fn resident_fallback_makes_later_lane_stops_nonmemoizable() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        });
        let file = project.file("main.py");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        assert!(context.materialize(&file).is_ok());
        assert!(context.resident_refused);
        assert!(brokk_bifrost_core::analyzer::carried_context::current_evaluation().is_none());
        assert!(
            context.cache.contains_key(&file),
            "a completed fallback stays cacheable"
        );
        assert!(
            context.reuse().is_content(),
            "successful fallback is content"
        );
        let completed = context.cache.remove(&file).unwrap();
        context.mark_execution_dependent();
        context.cache_materialization(file.clone(), completed.value);
        assert!(
            context.cache.contains_key(&file),
            "a prior file skip must not disable complete per-file memo reuse"
        );
        let stopped = project.file("stopped.py");
        context.cache_materialization(
            stopped.clone(),
            CachedSemanticMaterialization::RetainedBudgetExhausted,
        );
        assert_eq!(
            context.materialization_gate(&stopped).0,
            super::super::dispatch::DispatchStatus::ExceededBudget,
            "request-local stop records remain readable"
        );
        assert!(
            context.cache.contains_key(&file),
            "prior completed entries survive resident refusal"
        );
        assert!(!context.reuse().is_content());
    }

    #[test]
    fn context_created_outside_captures_uses_the_consuming_scope() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        });
        let evaluation =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (first, _) = crate::analyzer::semantic::judge_semantic_refusals(|| {
            assert!(context.materialize(&project.file("main.py")).is_ok());
            assert!(context.resident_refused);
            assert!(
                context
                    .budget
                    .admit(SemanticWork {
                        events: usize::MAX,
                        ..SemanticWork::default()
                    })
                    .is_err()
            );
            context.cache_materialization(
                project.file("first_stopped.py"),
                CachedSemanticMaterialization::RetainedBudgetExhausted,
            );
        });
        assert_eq!(
            first.reuse,
            ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other
            )
        );
        let (second, _) = crate::analyzer::semantic::judge_semantic_refusals(|| {
            context.refresh_resident_refusal();
            assert!(!context.resident_refused, "a sibling masks prior history");
            assert!(
                context
                    .budget
                    .admit(SemanticWork {
                        events: usize::MAX,
                        ..SemanticWork::default()
                    })
                    .is_err()
            );
            context.cache_materialization(
                project.file("stopped.py"),
                CachedSemanticMaterialization::RetainedBudgetExhausted,
            );
        });
        assert_eq!(
            second.reuse,
            ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::BudgetRefusal
            )
        );
    }

    #[test]
    fn cached_fallback_and_stop_provenance_follow_every_consuming_capture() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        });
        let evaluation =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let file = project.file("main.py");
        let stopped = project.file("stopped.py");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (first, _) = crate::analyzer::semantic::judge_semantic_refusals(|| {
            assert!(context.materialize(&file).is_ok());
        });
        assert!(first.reuse.is_content(), "completed fallback stays content");
        let attempts = context.attempts;
        let refusals = evaluation.resident_refusals();
        for artifact_only in [false, true] {
            let (hit, _) = crate::analyzer::semantic::judge_semantic_refusals(|| {
                assert!(
                    !brokk_bifrost_core::analyzer::carried_context::resident_refused_in_capture()
                );
                if artifact_only {
                    assert!(
                        context
                            .materialized_outcome(&file)
                            .unwrap()
                            .available_value()
                            .is_some()
                    );
                } else {
                    assert!(context.materialize(&file).is_ok());
                }
                assert!(
                    brokk_bifrost_core::analyzer::carried_context::resident_refused_in_capture()
                );
                assert!(
                    context
                        .budget
                        .admit(SemanticWork {
                            events: usize::MAX,
                            ..SemanticWork::default()
                        })
                        .is_err()
                );
                context.cache_materialization(
                    stopped.clone(),
                    CachedSemanticMaterialization::RetainedBudgetExhausted,
                );
            });
            assert_eq!(
                hit.reuse,
                ReuseVerdict::ExecutionDependent(
                    brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other
                )
            );
            assert_eq!(context.attempts, attempts, "the fallback was reused");
            assert_eq!(evaluation.resident_refusals(), refusals);
        }
        let (hit, _) = crate::analyzer::semantic::judge_semantic_refusals(|| {
            assert_eq!(
                context.materialized_outcome(&stopped).err(),
                Some(ArtifactUnavailable::BUDGET)
            );
            assert!(brokk_bifrost_core::analyzer::carried_context::resident_refused_in_capture());
            assert!(
                context
                    .budget
                    .admit(SemanticWork {
                        events: usize::MAX,
                        ..SemanticWork::default()
                    })
                    .is_err()
            );
        });
        assert_eq!(
            hit.reuse,
            ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other
            )
        );
    }

    #[test]
    fn resident_lane_stop_keeps_typed_outcomes_for_later_fitting_files() {
        let calls = "    sink()\n".repeat(64);
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "large.go",
                format!("package subject\nfunc sink() {{}}\nfunc large() {{\n{calls}}}\n"),
            )
            .file("small.go", "package subject\nfunc small() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let small = project.file("small.go");
        let mut census = crate::analyzer::semantic::SemanticBudget::default();
        let cancellation = CancellationToken::default();
        let small_outcome = workspace
            .materialize_program_semantics(
                &small,
                &mut crate::analyzer::semantic::SemanticRequest::new(&mut census, &cancellation),
            )
            .unwrap();
        let cap = crate::analyzer::semantic::retained_artifact_bytes(
            &small,
            small_outcome.available_value().unwrap(),
        )
        .unwrap()
        .saturating_add(4096);
        drop(small_outcome);
        let large = project.file("large.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.limits.max_retained_bytes = cap;
        context.start_artifact_window(large.clone());
        assert_eq!(
            context.materialized_outcome(&large).err(),
            Some(ArtifactUnavailable::BUDGET)
        );
        assert!(context.resident_refused);
        assert_eq!(
            context.materialization_gate(&large).0,
            super::super::dispatch::DispatchStatus::ExceededBudget
        );
        assert!(!context.reuse().is_content());
        context.release_artifact_window();
        context.start_artifact_window(small.clone());
        assert!(
            context
                .materialized_outcome(&small)
                .unwrap()
                .available_value()
                .is_some()
        );
        assert!(context.cache.contains_key(&small));
        context.release_artifact_window();
    }

    #[test]
    fn execution_memory_leases_share_base_and_survive_receipt_charge() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = project.file("main.py");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (root, _, _) = context.materialize(&file).expect("root");
        let mut budget =
            SemanticBudget::new(semantic_budget_limits(CodeQuerySemanticLimits::default()))
                .unwrap();
        let child = Arc::new(
            SemanticArtifact::try_new_over_shared_base(
                &root,
                std::iter::empty(),
                &mut budget,
                &CancellationToken::default(),
            )
            .expect("shared-base child"),
        );
        assert_eq!(
            root.base_allocation_identity(),
            child.base_allocation_identity()
        );
        let memory = ExecutionMemoryBudget::unlimited();
        let mut parent =
            SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone());
        let mut leases = parent.snapshot().into_child();
        let active = leases
            .retain_active_memory(&file, &root)
            .expect("active root");
        let root_bytes = memory.local_live_bytes();
        let window = leases.begin_window(0);
        window
            .retain_exact_owner(&file, &child, &Arc::new(()), 0)
            .expect("child lease");
        assert!(memory.local_live_bytes() > root_bytes);
        let both_bytes = memory.local_live_bytes();
        // Charging the same root through a lease shares its reservation pins.
        window
            .retain_exact_owner(&file, &root, &Arc::new(()), 0)
            .expect("root lease");
        // The explicit owner adds bookkeeping; the shared base is much larger.
        assert!(memory.local_live_bytes() - both_bytes < root.base_retained_bytes() as usize);
        window.commit(&mut leases).expect("commit window");
        drop(active);
        let bytes = memory.local_live_bytes();
        let charge = leases.into_charge();
        assert_eq!(memory.local_live_bytes(), bytes);
        parent
            .try_apply_charge(charge, 0)
            .expect("apply receipt lease charge");
        assert_eq!(memory.local_live_bytes(), bytes);
        drop(parent);
        assert_eq!(memory.local_live_bytes(), 0);
        let parent = SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone());
        let mut leases = parent.snapshot().into_child();
        let window = leases.begin_window(0);
        window
            .retain_exact_owner(&file, &root, &Arc::new(()), 0)
            .expect("lease for discarded receipt");
        window.commit(&mut leases).expect("stage discarded receipt");
        let charge = leases.into_charge();
        assert!(memory.local_live_bytes() > 0);
        drop(charge);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    #[hardwon("#15819: rejected semantic artifacts kept their active memory pin")]
    fn retained_artifact_refusal_releases_new_active_pin() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("first.py", "def first():\n    pass\n")
            .file("second.py", "def second():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let first = project.file("first.py");
        let second = project.file("second.py");
        let memory = ExecutionMemoryBudget::unlimited();
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.active_reservation = MemoryReservation::new(memory.clone());
        context.artifact_leases =
            SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone())
                .snapshot()
                .into_child();
        // Constrain the physical admission after constructing the provider's budget.
        context.limits.max_retained_bytes = 1;
        assert!(context.materialize(&first).is_err());
        assert!(context.budget_exhausted);
        assert!(context.active_artifacts.is_empty());
        assert_eq!(memory.local_live_bytes(), 0);
        context.limits.max_retained_bytes = usize::MAX;
        assert!(context.materialize(&second).is_ok());
    }

    #[test]
    #[hardwon(
        "#15819: review of #15819: active artifact memory refusal lost the execution budget bytes"
    )]
    fn active_artifact_memory_refusal_reports_execution_budget() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = project.file("main.py");
        let mut producer =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, _, _) = producer.materialize(&file).expect("artifact");
        let memory = ExecutionMemoryBudget::new(1, None);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.artifact_leases =
            SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone())
                .snapshot()
                .into_child();
        let SemanticArtifactLeaseError::Memory(exceeded) = context
            .retained_artifact_bytes_if_unleased(&file, &artifact)
            .unwrap_err()
        else {
            panic!("execution-memory refusal")
        };
        assert!(exceeded.attempted_bytes > 1);
        assert_eq!(exceeded.live_bytes, 0);
        assert_eq!(exceeded.capacity_bytes, 1);
        assert!(
            context
                .active_artifact_bytes_or_refuse(&file, &artifact, None)
                .is_err()
        );
        let diagnostics = context.take_diagnostics();
        let diagnostic = diagnostics
            .iter()
            .find(|d| d.code == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted)
            .expect("execution budget diagnostic");
        assert_eq!(diagnostic.message.as_str(), exceeded.to_string());
        assert_eq!(diagnostic.exhausted_roots[0].lane, "query/pipeline_bytes");
    }

    #[test]
    fn tight_execution_memory_budget_reports_existing_semantic_exhaustion() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig::default());
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = project.file("main.py");
        let memory = ExecutionMemoryBudget::new(1, None);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.active_reservation = MemoryReservation::new(memory.clone());
        context.artifact_leases =
            SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone())
                .snapshot()
                .into_child();
        context.start_artifact_window(file.clone());
        assert!(context.materialize(&file).is_err());
        assert!(context.budget_exhausted);
        assert!(
            context
                .take_diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code
                    == CodeQueryDiagnosticCode::ExecutionMemoryBudgetExhausted
                    && diagnostic.impact == CodeQueryDiagnosticImpact::Incomplete)
        );
        drop(context);
        assert_eq!(memory.local_live_bytes(), 0);
    }

    #[test]
    fn semantic_source_snapshot_retained_bytes_include_both_arc_allocations() {
        let short = SemanticSourceSnapshot::new("one line\n".to_owned());
        let source = (0..4_096)
            .map(|line| format!("line {line}: {}\n", "source".repeat(8)))
            .collect::<String>();
        let many_lines = SemanticSourceSnapshot::new(source.clone());
        let minimum = size_of::<SemanticSourceSnapshot>()
            .saturating_add(4 * size_of::<usize>())
            .saturating_add(4 * size_of::<usize>())
            .saturating_add(2 * (align_of::<usize>() - 1))
            .saturating_add(source.len())
            .saturating_add(
                many_lines
                    .line_starts
                    .len()
                    .saturating_mul(size_of::<usize>()),
            );

        assert!(many_lines.retained_bytes() >= minimum);
        assert!(
            many_lines.retained_bytes()
                >= short
                    .retained_bytes()
                    .saturating_add(source.len().saturating_sub(short.source.len())),
            "long sources and their line indexes must increase physical headroom"
        );
    }

    #[test]
    fn semantic_source_snapshot_consumes_exact_lease_window_headroom() {
        let source = (0..4_096)
            .map(|line| format!("line {line}: {}\n", "source".repeat(8)))
            .collect::<String>();
        let source = SemanticSourceSnapshot::new(source);
        let source_bytes = source.retained_bytes();
        let leases = SemanticArtifactLeaseSet::new(source_bytes - 1);
        let mut child = leases.snapshot().into_child();
        let window = child.begin_window(source_bytes);

        let Some(SemanticArtifactLeaseError::Capacity(exceeded)) = window.overflow() else {
            panic!("source-only over-cap window must report typed capacity exhaustion")
        };
        assert_eq!(exceeded.limit(), source_bytes - 1);
        assert_eq!(exceeded.attempted(), source_bytes);
        window.discard();
        assert_eq!(
            child.into_charge().len(),
            0,
            "an initially over-cap source window must not retain any lease"
        );
    }

    #[test]
    fn caught_statement_entry_snapshot_mismatch_is_execution_dependent() {
        use crate::analyzer::i_analyzer::capture_query_reads_judged;
        use crate::analyzer::semantic::statement_entries::{
            StatementEntryIndex, StatementEntryOpen,
        };
        use brokk_bifrost_core::analyzer::prepared_syntax::{
            PreparedSourceOrigin, PreparedSyntaxSource, PreparedSyntaxTree,
        };
        use brokk_bifrost_core::analyzer::reuse_verdict::CarriesReuseVerdict;
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, source, _) = context.materialize(&file).expect("real Go artifact");
        let procedure = artifact
            .procedure_handle(artifact.procedures()[0].id())
            .unwrap();
        let tree = crate::analyzer::usages::get_definition::parse_tree_for_language(
            &file,
            crate::analyzer::Language::Go,
            &source.source,
        )
        .unwrap();
        let prepared = PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(source.source.clone()),
            tree,
            source.line_starts.to_vec(),
            artifact.key().language(),
            PreparedSourceOrigin::Disk,
        );
        assert!(StatementEntryIndex::new(&procedure, &file, &prepared).is_ok());
        let (answer, reads) = capture_query_reads_judged(workspace.analyzer(), || {
            let Err(open) =
                StatementEntryIndex::new(&procedure, &project.file("other.go"), &prepared)
            else {
                panic!("another file's source does not match the artifact");
            };
            assert_eq!(open, StatementEntryOpen::SourceSnapshotMismatch);
            // A consumer catches the mismatch without emitting a diagnostic,
            // and keeps its verdict.
            (17, open.reuse_verdict())
        });
        assert_eq!(answer, 17);
        assert!(reads.execution_dependences() > 0);
        assert_eq!(
            reads.explicit_verdict(),
            brokk_bifrost_core::analyzer::reuse_verdict::ReuseVerdict::ExecutionDependent(
                brokk_bifrost_core::analyzer::reuse_verdict::ExecutionCause::Other
            )
        );
        assert!(!reads.is_bounded());
    }

    #[test]
    fn held_complete_seed_survives_ordinary_eviction_and_root_dispatch() {
        use crate::analyzer::semantic::WorkspaceIcfgProvider;

        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                "package subject\n\nfunc callee() {}\nfunc subject() { callee() }\n",
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("subject.go");
        let token = CancellationToken::new();
        let mut seed_budget = SemanticBudget::default();
        let SemanticOutcome::Complete { value: seed, .. } = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut seed_budget, &token),
            )
            .expect("seed provider acquisition")
        else {
            panic!("the single-file fixture must have complete native semantics");
        };
        let procedure = seed
            .procedures()
            .iter()
            .find(|procedure| !procedure.call_sites().is_empty())
            .expect("the fixture has a structured ordinary call");
        let seed_handle = seed.procedure_handle(procedure.id()).expect("seed handle");
        let call = &procedure.call_sites()[0];
        let span = procedure
            .source_mapping(call.source)
            .expect("the call has a structured source mapping")
            .locator
            .anchor()
            .span();
        let range = super::super::type_flow::source_range(span);

        // This fixture performs no source, model, stored-publication or
        // interpretation change between touches. Only ordinary cache eviction
        // varies; a different built_from provenance is a separate contract.
        let mut legacy_budget = SemanticBudget::default();
        let SemanticOutcome::Complete { value: legacy, .. } = workspace
            .materialize_program_semantics(
                &file,
                &mut SemanticRequest::new(&mut legacy_budget, &token),
            )
            .expect("legacy fresh-ledger provider acquisition")
        else {
            panic!("the legacy entry must admit this complete artifact");
        };
        assert!(Arc::ptr_eq(&legacy, &seed));
        let legacy_census = legacy_budget.resident_census();
        let legacy_remaining = legacy_budget.remaining();
        assert_eq!(legacy_budget.refusal_count(), 0);
        let hooks = workspace.analyzer().test_hooks();
        let materializations = hooks.semantic_materialization_census_for_test();
        let (_, initial_file_work) = materializations
            .iter()
            .find(|(path, _)| path == seed.key().path())
            .expect("the actual provider records the fixture's materialization");
        let initial_file_work = *initial_file_work;
        let mut runs = Vec::new();

        for evict in [false, true] {
            // One fresh default grant per independent comparison arm, never
            // replaced between held admission, file lookup and dispatch.
            let mut budget = SemanticBudget::default();
            budget.admit_held_artifact(&seed).expect("held seed fits");
            assert_eq!(budget.resident_census(), legacy_census);
            assert_eq!(budget.remaining(), legacy_remaining);
            assert_eq!(budget.refusal_count(), 0);
            let census_before = budget.resident_census();
            let remaining_before = budget.remaining();
            if evict {
                hooks.arm_evaluation_root_continuation_semantic_cache_invalidation_for_test();
                hooks.invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test();
                assert_eq!(
                    hooks
                        .evaluation_root_continuation_semantic_cache_revival_census_for_test()
                        .operations,
                    0,
                    "the armed ordinary-eviction witness starts before revival"
                );
            }
            let SemanticOutcome::Complete {
                value: looked_up, ..
            } = workspace
                .materialize_program_semantics(
                    &file,
                    &mut SemanticRequest::new(&mut budget, &token),
                )
                .expect("actual workspace file lookup after held admission")
            else {
                panic!("ordinary eviction must not change a complete seed lookup");
            };
            assert!(Arc::ptr_eq(&looked_up, seed_handle.artifact()));
            assert_eq!(budget.resident_census(), census_before);
            assert_eq!(budget.remaining(), remaining_before);
            assert_eq!(budget.refusal_count(), 0);
            if evict {
                let revival =
                    hooks.evaluation_root_continuation_semantic_cache_revival_census_for_test();
                assert!(
                    revival.operations > 0,
                    "the file lookup must actually revive"
                );
                assert_eq!(revival.distinct_artifacts, 1);
                // Force a second real miss at the root dispatch's file-key
                // acquisition, rather than letting the first lookup warm it.
                hooks.arm_evaluation_root_continuation_semantic_cache_invalidation_for_test();
                hooks.invalidate_evaluation_root_continuation_semantic_cache_if_armed_for_test();
            }
            let provider = WorkspaceIcfgProvider::new(&workspace);
            let SemanticOutcome::Complete {
                value: dispatch, ..
            } = provider
                .oracle()
                .dispatch_at_source(&file, range, &mut SemanticRequest::new(&mut budget, &token))
                .expect("actual root dispatch performs its provider file lookup")
            else {
                panic!("the same-file ordinary call must have complete dispatch");
            };
            assert!(!dispatch.observations().is_empty());
            assert!(dispatch.target_candidates().next().is_some());
            for observation in dispatch.observations() {
                assert!(Arc::ptr_eq(
                    observation.call().procedure().artifact(),
                    seed_handle.artifact()
                ));
            }
            assert_eq!(budget.refusal_count(), 0);
            if evict {
                let revival =
                    hooks.evaluation_root_continuation_semantic_cache_revival_census_for_test();
                assert!(
                    revival.operations > 0,
                    "dispatch must actually revive its root"
                );
                assert_eq!(revival.distinct_artifacts, 1);
            }
            let materializations = hooks.semantic_materialization_census_for_test();
            let (_, file_work) = materializations
                .iter()
                .find(|(path, _)| path == seed.key().path())
                .expect("the root still has provider materialization telemetry");
            assert_eq!(
                file_work.lowerings, initial_file_work.lowerings,
                "ordinary eviction cannot lower a still-held root again"
            );
            assert!(
                file_work.repeat_hits > initial_file_work.repeat_hits,
                "the same admitted allocation is served by the actual provider"
            );
            // Dispatch can retain additional legitimate oracle state. Compare
            // its matched stage, not the pre-dispatch root-only census, and
            // compare resident allowance rather than repeat-lookup telemetry.
            runs.push((
                budget.resident_census(),
                budget.remaining(),
                budget.refusal_count(),
                dispatch,
            ));
        }
        let (normal_census, normal_remaining, normal_refusals, normal_dispatch) = &runs[0];
        let (evicted_census, evicted_remaining, evicted_refusals, evicted_dispatch) = &runs[1];
        assert_eq!(normal_census, evicted_census);
        assert_eq!(normal_remaining, evicted_remaining);
        assert_eq!(normal_refusals, evicted_refusals);
        assert_eq!(normal_dispatch.coverage(), evicted_dispatch.coverage());
        assert_eq!(
            normal_dispatch.observations().len(),
            evicted_dispatch.observations().len()
        );
        for (normal, evicted) in normal_dispatch
            .observations()
            .iter()
            .zip(evicted_dispatch.observations())
        {
            assert_eq!(normal.call(), evicted.call(), "exact native call identity");
            assert_eq!(normal.quality, evicted.quality);
            assert_eq!(
                normal
                    .dispatch()
                    .candidates()
                    .iter()
                    .map(|candidate| &candidate.target)
                    .collect::<Vec<_>>(),
                evicted
                    .dispatch()
                    .candidates()
                    .iter()
                    .map(|candidate| &candidate.target)
                    .collect::<Vec<_>>(),
                "native target artifact and interpretation identities remain exact"
            );
            // Each independent oracle may allocate its own relation arena.
            // The shared comparator checks its complete owner/record content
            // and relation ordinals while preserving exact native target
            // equality, proof, completeness, boundaries and coverage.
            assert!(
                normal.dispatch().has_same_content(evicted.dispatch()),
                "ordinary eviction preserves the full dispatch answer: {normal:#?} vs {evicted:#?}"
            );
            if normal.dispatch() != evicted.dispatch() {
                let normal_arena = normal
                    .dispatch()
                    .relation_anchor()
                    .expect("the fixture's dispatch retains relation provenance");
                let evicted_arena = evicted
                    .dispatch()
                    .relation_anchor()
                    .expect("the matched dispatch retains relation provenance");
                assert!(normal_arena.has_same_arena_content(evicted_arena));
                assert!(
                    !normal_arena.same_arena(evicted_arena),
                    "the remaining native equality difference is the independent relation arena"
                );
            }
        }
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#14156: artifact admission refusal lost its operational Budget cause"
    )]
    fn flow_seed_refusal_reports_exact_charge_without_stopping_query_traversal() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut semantic =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, _, _) = semantic.materialize(&file).expect("real native artifact");
        let points = artifact.work().program_points;
        assert!(points > 1, "the fixture must exceed a positive row limit");
        let mut operation_budget = SemanticBudget::new(SemanticWork {
            program_points: points - 1,
            ..SemanticWork::default_limits()
        })
        .expect("positive operation limits");
        let exceeded = operation_budget
            .admit_held_artifact(&artifact)
            .expect_err("the native census exceeds the operation's point limit");
        assert_eq!(exceeded.dimension(), SemanticBudgetDimension::ProgramPoints);
        let _ = semantic.take_diagnostics();
        for _ in 0..2 {
            semantic.report_seed_admission_refusal(&file, exceeded);
            let diagnostics = semantic.take_diagnostics();
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("one diagnostic for the refused seed: {diagnostics:?}");
            };
            assert_eq!(
                diagnostic.code,
                CodeQueryDiagnosticCode::SemanticBudgetExhausted
            );
            assert_eq!(
                diagnostic.incompleteness.execution_cause(),
                Some(DerivationExecutionCause::Budget)
            );
            let [root] = diagnostic.exhausted_roots.as_slice() else {
                panic!("one exhausted root: {diagnostic:?}");
            };
            assert_eq!(root.path, "subject.go");
            assert_eq!(
                root.lane,
                format!("semantic/{}", exceeded.dimension().label())
            );
            assert_eq!(
                root.charge,
                Some(CodeQueryExhaustedCharge {
                    attempted: points,
                    limit: points - 1,
                })
            );
        }
        assert_eq!(operation_budget.refusal_count(), 1);
        assert_eq!(semantic.budget.refusal_count(), 0);
        assert!(semantic.charge_consumer_traversal(&file, 1, "separate semantic consumer"));
    }

    fn receipt_workspace() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", "package subject\n\nfunc subject() {}\n")
            .file("first.unsupported", "first\n")
            .file("second.unsupported", "second\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        (project, workspace)
    }

    fn source_call_index_workspace() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
        let calls = (0..32).map(|_| "    sink()\n").collect::<String>();
        let source =
            format!("package subject\n\nfunc sink() {{}}\n\nfunc subject() {{\n{calls}}}\n");
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        (project, workspace)
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#13314: equal-span source calls must not select one owner for exact lookups"
    )]
    fn exact_source_call_rejects_equal_span_ties() {
        let (project, workspace) = source_call_index_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.start_artifact_window(file.clone());
        let (artifact, _, _) = context.materialize(&file).unwrap();
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| p.call_sites().len() >= 2)
            .unwrap();
        let index = context
            .procedure_source_call_index(&file, &artifact, procedure.id())
            .unwrap();
        let first = index.candidates[0].clone();
        let mut second = index.candidates[1].clone();
        assert_ne!(first.call.id(), second.call.id());
        second.span = first.span.clone();
        let range = crate::analyzer::Range {
            start_byte: first.span.start,
            end_byte: first.span.end,
            start_line: 0,
            end_line: 0,
        };
        let single = Arc::new(SemanticSourceCallIndex {
            candidates: Box::new([first.clone()]),
        });
        assert!(unique_exact_source_call_candidate(&[single], range).is_some());
        let tied = Arc::new(SemanticSourceCallIndex {
            candidates: Box::new([first, second]),
        });
        assert!(unique_exact_source_call_candidate(&[tied], range).is_none());
    }

    fn assert_independent_row_keeps_the_window_pinned(
        workspace: &WorkspaceAnalyzer,
        file: &ProjectFile,
        source_artifact: &Arc<SemanticArtifact>,
        value: super::super::PipelineValue,
    ) {
        let side = |value| super::super::PipelineRow {
            call_path_evidence: None,
            value,
            traces: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        let pair = super::super::PipelinePair {
            left: side(super::super::PipelineValue::File(file.clone())),
            right: side(value.clone()),
        };
        let pair_value = super::super::PipelineValue::CrossDomain(Box::new(
            super::super::cross_domain::CrossDomainValue::Correlated {
                pair: super::super::BudgetedArc::new_untracked(pair),
                key: String::new(),
                binding: super::super::cross_domain::CrossDomainBinding::Unique,
            },
        ));
        assert!(super::super::pipeline_value_retains_semantic_artifact(
            &pair_value
        ));
        assert!(super::super::pipeline_value_retains_semantic_artifact(
            &value
        ));
        let join_pair = super::super::PipelineValue::Pair(
            super::super::BudgetedArc::new_untracked(super::super::PipelinePair {
                left: side(super::super::PipelineValue::File(file.clone())),
                right: side(value),
            }),
        );
        let row = super::super::PipelineRow {
            call_path_evidence: None,
            value: join_pair,
            traces: Vec::new(),
            provenance_truncated: false,
            row_projection: Vec::new(),
            tracked_bytes: 0,
        };
        let mut context =
            SemanticQueryContext::new(workspace, None, CodeQuerySemanticLimits::default());
        assert!(context.can_start_artifact_windows());
        context.set_pinned_downstream_row_holders(usize::from(
            super::super::pipeline_row_retains_semantic_artifact(&row),
        ));
        assert!(context.cache.is_empty());
        assert!(
            !context.can_start_artifact_windows(),
            "a holder from another allocation prevents a window even with an empty cache"
        );

        let (local_artifact, _, _) = context.materialize(file).expect("the local file fits");
        assert!(
            !Arc::ptr_eq(source_artifact, &local_artifact),
            "the native payload is independent of this context's allocation"
        );
        let local = Arc::downgrade(&local_artifact);
        drop(local_artifact);
        context.release_unreferenced_artifacts();
        let retained = context
            .materialized_outcome(file)
            .expect("a guarded release retains the cached outcome");
        assert!(Arc::ptr_eq(
            retained.available_value().expect("retained artifact"),
            &local.upgrade().expect("the registration remains live")
        ));
        assert_eq!(context.work().materialization_attempts, 1);
        drop(retained);

        // This is the operand-drain boundary: no native row remains when its
        // registration is reset, and ordinary release can close the window.
        drop(row);
        context.set_pinned_downstream_row_holders(0);
        context.release_unreferenced_artifacts();
        assert!(context.cache.is_empty());
        assert_eq!(context.physical_retained_bytes(), 0);
        assert!(context.can_start_artifact_windows());
        drop(
            context
                .materialize(file)
                .expect("a later operand re-acquires"),
        );
        assert_eq!(context.work().materialization_attempts, 2);
    }

    #[test]
    #[hardwon(
        "#14156: full and partial native row holders outside the semantic cache could start an unmetered artifact window"
    )]
    fn independent_native_observations_pin_full_and_partial_artifact_windows() {
        use super::super::{
            PipelineValue, ReceiverAnalysisOutcome, ReceiverAnalysisValue, ReceiverQueryAnalysis,
            ReceiverQueryOperation, ReceiverQueryReport,
        };
        use crate::analyzer::semantic::{
            CandidateCoverage, ObservationPhase, OracleCallContext, OracleLimits, PointsToResult,
            SemanticValueKind, SourcePointsToResult, ValueAtPoint,
        };
        use crate::analyzer::usages::receiver_query::ReceiverQuerySite;

        let source = "package subject\nfunc subject(input int) int { value := input; if value > 0 { return value }; return 0 }\n";
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", source)
            .build();
        let source_workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let local_workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("subject.go");

        for partial in [false, true] {
            let mut context = SemanticQueryContext::new(
                &source_workspace,
                None,
                CodeQuerySemanticLimits::default(),
            );
            let (artifact, _, _) = context.materialize(&file).expect("real Go artifact");
            if partial {
                let Some(CachedSemanticMaterialization::Outcome { outcome, .. }) =
                    context.cache.get_mut(&file).map(|record| &mut record.value)
                else {
                    panic!("the real materialization retained its outcome");
                };
                // A conservative partial envelope around the same real IR:
                // this changes no handles, source, admission or artifact rows.
                *outcome = SemanticOutcome::Unknown {
                    partial: Some(Arc::clone(&artifact)),
                    work: SemanticWork::default(),
                };
            }
            let (_, source_snapshot, quality) = context
                .materialize(&file)
                .expect("available native payload");
            let outcome = context.materialized_outcome(&file).expect("native outcome");
            assert_eq!(outcome.is_complete(), !partial);
            let semantics = artifact
                .procedures()
                .iter()
                .find(|procedure| {
                    procedure
                        .values()
                        .iter()
                        .any(|value| matches!(&value.kind, SemanticValueKind::Parameter { .. }))
                })
                .expect("the fixture has a parameter-bearing procedure");
            let handle = artifact.procedure_handle(semantics.id()).unwrap();
            let parameter = semantics
                .values()
                .iter()
                .find(|value| matches!(&value.kind, SemanticValueKind::Parameter { .. }))
                .unwrap();
            let point = semantics.points().first().expect("entry point");
            let observation = ValueAtPoint::new(
                handle.value_handle(parameter.id).unwrap(),
                handle.point_handle(point.id).unwrap(),
                ObservationPhase::BeforeEffects,
                OracleCallContext::empty(),
            )
            .unwrap();
            let coverage = if partial {
                CandidateCoverage::Open
            } else {
                CandidateCoverage::Exhaustive
            };
            let points_to = PointsToResult::new(
                observation,
                std::iter::empty(),
                coverage,
                OracleLimits::default(),
            )
            .unwrap();
            let receiver = ReceiverAnalysisValue {
                report: ReceiverQueryReport {
                    operation: ReceiverQueryOperation::PointsTo,
                    site: ReceiverQuerySite {
                        file: file.clone(),
                        language: Language::Go,
                        range: crate::analyzer::Range {
                            start_byte: 0,
                            end_byte: source.len(),
                            start_line: 1,
                            end_line: 3,
                        },
                        text: source.to_string(),
                        syntax_kind: "identifier".to_string(),
                        member_name: None,
                    },
                    analysis: ReceiverQueryAnalysis::Values(ReceiverAnalysisOutcome::Precise(
                        Vec::new(),
                    )),
                    member_range: None,
                    work: Default::default(),
                    candidates_truncated: false,
                    semantic_unsupported: None,
                    definition_diagnostics: Vec::new(),
                    possible_candidates_suppressed: false,
                    points_to: Some(SourcePointsToResult {
                        observations: Box::new([points_to]),
                        coverage,
                        source_observations_complete: !partial,
                    }),
                },
                capture: None,
                site_id: "fixture-observation".to_string(),
                site_ast_id: None,
                member_forms: Vec::new(),
            };
            assert!(receiver.report.points_to.as_ref().unwrap().is_empty());
            assert_eq!(
                receiver
                    .report
                    .points_to
                    .as_ref()
                    .unwrap()
                    .observations()
                    .len(),
                1,
                "an empty object set still holds the observation's handles"
            );

            let procedure = SemanticProcedureValue {
                handle: handle.clone(),
                file: file.clone(),
                source: source_snapshot,
                quality,
            };
            let mut cache = super::super::flow_state::FlowStateTraversalCache::new(
                context.semantic_model_input.clone(),
            );
            let state =
                cache.for_materialized_procedure(&source_workspace, &file, outcome, &handle, None);
            let index = state
                .procedures
                .iter()
                .position(|derived| derived.procedure == handle.id())
                .unwrap();
            assert!(!state.procedures[index].events.is_empty());
            assert!(!state.procedures[index].relations.is_empty());
            let id: Arc<str> = Arc::from(procedure.wire_id());
            let mut values = vec![
                PipelineValue::StateEvent(Box::new(super::super::flow_state::StateEventValue {
                    file_state: Arc::clone(&state),
                    procedure_index: index,
                    event: 0,
                    published_axes: brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet::ALL,
                    file: file.clone(),
                    procedure_id: Arc::clone(&id),
                    procedure: handle.clone(),
                    diagnostic_procedure: procedure.clone(),
                    selected_property_origin: None,
                })),
                PipelineValue::FlowRelation(Box::new(
                    super::super::flow_state::FlowRelationValue {
                        file_state: state,
                        procedure_index: index,
                        relation: 0,
                        published_axes: brokk_bifrost_flow_lib::flow_state::FlowStateAxisSet::ALL,
                        file: file.clone(),
                        procedure_id: id,
                        procedure: handle.clone(),
                        diagnostic_procedure: procedure.clone(),
                        selected_property: None,
                    },
                )),
                PipelineValue::ReceiverAnalysis(Box::new(receiver.clone())),
                PipelineValue::CrossDomain(Box::new(
                    super::super::cross_domain::CrossDomainValue::CodeWitness(Box::new(
                        PipelineValue::CrossDomain(Box::new(
                            super::super::cross_domain::CrossDomainValue::CodeWitness(Box::new(
                                PipelineValue::ReceiverAnalysis(Box::new(receiver)),
                            )),
                        )),
                    )),
                )),
            ];
            let guard = semantics
                .guard_facts()
                .first()
                .expect("the if has a real guard");
            values.push(PipelineValue::Guard(Box::new(
                super::super::guards::GuardValue {
                    procedure,
                    guard: guard.id,
                },
            )));
            for value in values {
                assert_independent_row_keeps_the_window_pinned(
                    &local_workspace,
                    &file,
                    &artifact,
                    value,
                );
            }
        }
    }

    #[test]
    #[hardwon("#8962: one 3,616-line file exceeded the default per-lane event grant")]
    fn one_large_file_fits_its_own_artifact_window() {
        let calls = (0..64).map(|_| "    sink()\n").collect::<String>();
        let source = format!("package subject\nfunc sink() {{}}\nfunc subject() {{\n{calls}}}\n");
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("subject.go");
        let limits = CodeQuerySemanticLimits {
            max_retained_bytes: 7 * 256 * 1024,
            ..CodeQuerySemanticLimits::default()
        };
        let mut context = SemanticQueryContext::new(&workspace, None, limits);
        let default_event_grant = context.budget.limits().events;
        context.start_artifact_window(file.clone());
        let (artifact, _, _) = context.materialize(&file).unwrap_or_else(|_| {
            panic!(
                "one large file fits its own window: {:?}",
                context.diagnostics
            )
        });
        assert!(artifact.work().events > 0);
        assert_eq!(
            context.budget.limits().events,
            default_event_grant + artifact.work().events
        );
        drop(artifact);
        context.release_artifact_window();
        assert_eq!(context.budget.limits().events, default_event_grant);
        assert!(!context.budget_exhausted);
    }

    #[test]
    fn released_artifact_refunds_its_exact_resident_work_and_reacquires_free() {
        let calls = "    sink()\n".repeat(32);
        let source = format!("package subject\nfunc sink() {{}}\nfunc subject() {{\n{calls}}}\n");
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let artifact = context.materialize(&file).expect("file materializes").0;
        let work = artifact.work();
        assert_eq!(context.budget.resident(), work);
        drop(artifact);

        context.release_unreferenced_artifacts();
        assert_eq!(context.budget.resident(), SemanticWork::default());

        let artifact = context.materialize(&file).expect("file re-acquires").0;
        assert_eq!(context.budget.resident(), work);
        assert_eq!(context.work().materialization_attempts, 2);
        drop(artifact);
        context.release_unreferenced_artifacts();
        assert_eq!(context.budget.resident(), SemanticWork::default());
    }

    #[test]
    #[hardwon(
        "#14156: a missing semantic artifact reported no typed cause, and a later hit hid the native outcome"
    )]
    fn artifact_requests_report_the_producer_cause_and_hits_keep_the_native_outcome() {
        let (project, workspace) = receipt_workspace();
        let subject = project.file("subject.go");
        let refused = project.file("first.unsupported");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, _, _) = context
            .materialize(&subject)
            .expect("the Go subject materializes");

        // An outcome without an artifact refuses with the cause its own
        // diagnostic carries, on the first miss and on the hit after it.
        let first = context
            .materialized_outcome(&refused)
            .expect_err("a file without a semantic artifact is refused");
        assert_eq!(context.materialized_outcome(&refused).err(), Some(first));
        assert!(context.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == first.code() && diagnostic.incompleteness == first.cause()
        }));

        // A cached Cancelled partial keeps its artifact for an artifact-only
        // hit and still refuses a consumer that needs source.
        let work = SemanticWork::default();
        context.cache_materialization(
            subject.clone(),
            CachedSemanticMaterialization::Outcome {
                outcome: SemanticOutcome::Cancelled {
                    partial: Some(Arc::clone(&artifact)),
                    work,
                },
                source: None,
                source_refusal: Some(SemanticSourceRefusal::ArtifactRevisionMismatch),
            },
        );
        let hit = context
            .materialized_outcome(&subject)
            .expect("an artifact-only hit keeps the cancelled partial");
        assert!(matches!(hit, SemanticOutcome::Cancelled { .. }));
        assert!(Arc::ptr_eq(
            hit.available_value().expect("partial artifact"),
            &artifact
        ));
        assert_eq!(
            context.materialize(&subject).err(),
            Some(ArtifactUnavailable::CANCELLED)
        );
        assert!(context.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::Cancelled
                && diagnostic.incompleteness
                    == Incompleteness::Operational(DerivationExecutionCause::Cancelled)
        }));

        // A complete outcome whose source was refused derives artifact-only
        // and refuses a source consumer with the recorded snapshot cause.
        context.take_diagnostics();
        context.cache_materialization(
            subject.clone(),
            CachedSemanticMaterialization::Outcome {
                outcome: SemanticOutcome::Complete {
                    value: Arc::clone(&artifact),
                    work: SemanticWork::default(),
                },
                source: None,
                source_refusal: Some(SemanticSourceRefusal::ArtifactRevisionMismatch),
            },
        );
        let hit = context
            .materialized_outcome(&subject)
            .expect("an artifact-only hit keeps the complete outcome");
        assert!(hit.is_complete());
        assert!(context.take_diagnostics().is_empty());
        assert_eq!(
            context.materialize(&subject).err(),
            Some(ArtifactUnavailable::SNAPSHOT)
        );
        assert!(context.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.code == ArtifactUnavailable::SNAPSHOT.code()
                && diagnostic.incompleteness == ArtifactUnavailable::SNAPSHOT.cause()
        }));
    }

    #[test]
    fn oversized_call_binding_long_path_is_bounded() {
        let project = InlineTestProject::with_language(Language::Go)
            .file("small.go", "package subject\n")
            .file("other.go", "package subject\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let anchor = project.file("small.go");
        let long_path = format!("{}file.go", "segment/".repeat(700));
        let file = anchor.with_rel_path(long_path);
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.budget_exhausted = true;
        context.retained_capacity_refusals = 1;
        context.push_exhausted_diagnostic(
            &file,
            "semantic retained-artifact byte budget exhausted",
            "semantic/retained_bytes",
            None,
        );
        context.file_admission_needs.insert(
            file.clone(),
            (
                0,
                context.limits.max_retained_bytes.saturating_add(1),
                false,
            ),
        );
        assert!(context.skip_oversized_call_binding_file(&file, (0, 0, 0, 0)));
        let message = &context.diagnostics[0].message;
        assert!(
            message.len()
                <= brokk_bifrost_core::bounded_output::MAX_DIAGNOSTIC_MESSAGE_BYTES
                    - brokk_bifrost_core::bounded_output::BUDGET_ANNOTATION_RESERVE
        );
        assert!(message.contains("message_digest="));

        // A later operation in the same query can report the same refusal
        // after the first operation rewrote its diagnostic for the skip.
        let annotated = message.clone();
        let marker = (0, context.diagnostics.len(), 1, 0);
        context.budget_exhausted = true;
        context.retained_capacity_refusals += 1;
        context.push_exhausted_diagnostic(
            &file,
            "semantic retained-artifact byte budget exhausted",
            "semantic/retained_bytes",
            None,
        );
        assert_eq!(context.diagnostics.len(), 1);
        assert_eq!(context.diagnostics[0].message, annotated);
        assert!(!context.skip_oversized_call_binding_file(&file, marker));

        // A saved reporting scope may outlive a drain of the diagnostics.
        let saved = std::mem::take(&mut context.reporting);
        assert_eq!(context.take_diagnostics().len(), 1);
        context.reporting = saved;
        context.push_exhausted_diagnostic(
            &file,
            "semantic retained-artifact byte budget exhausted",
            "semantic/retained_bytes",
            None,
        );
        assert!(context.diagnostics.is_empty());
        assert!(context.exhausted_reasons.is_empty());

        // A stale entry still merges its origin into a matching current
        // diagnostic, just as before the ledger retained indices.
        context.take_diagnostics();
        let other = project.file("other.go");
        let record = |context: &mut SemanticQueryContext<'_>, file: &ProjectFile| {
            context.record_diagnostic(
                (
                    CodeQueryDiagnosticCode::SemanticAnalysisPartial,
                    Incompleteness::Content,
                ),
                CodeQueryDiagnosticImpact::Incomplete,
                file,
                brokk_bifrost_core::bounded_output::BoundedProse::fixed("shared content gap"),
                Vec::new(),
                SemanticDiagnosticScope::File {
                    withholds_file_only: false,
                },
            )
        };
        assert_eq!(record(&mut context, &anchor), Some(0));
        let saved = std::mem::take(&mut context.reporting);
        context.take_diagnostics();
        assert_eq!(record(&mut context, &other), Some(0));
        context.reporting = saved;
        assert_eq!(record(&mut context, &anchor), None);
        let mut expected = super::super::DiagnosticOriginPaths::single_file(&other);
        expected.merge(&super::super::DiagnosticOriginPaths::single_file(&anchor));
        assert_eq!(context.diagnostics.len(), 1);
        assert_eq!(context.diagnostics[0].origin_paths, expected);
    }

    #[test]
    fn call_bindings_standalone_need_includes_exact_source_snapshot() {
        let calls = "    sink()\n".repeat(64);
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "large.go",
                format!("package subject\nfunc sink() {{}}\nfunc large() {{\n{calls}}}\n"),
            )
            .file("small.go", "package subject\nfunc small() {}\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let large = project.file("large.go");
        let mut calibration =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let (artifact, source, _) = calibration.materialize(&large).unwrap();
        assert!(calibration.file_admission_needs.is_empty());
        {
            let _proof = calibration.call_binding_admission_marker();
            assert!(calibration.materialize(&project.file("small.go")).is_ok());
            assert!(calibration.file_admission_needs.is_empty());
        }
        assert!(
            !calibration
                .call_binding_proof_armed
                .load(std::sync::atomic::Ordering::Relaxed)
        );
        let artifact_bytes =
            crate::analyzer::semantic::retained_artifact_bytes(&large, &artifact).unwrap();
        let snapshot_bytes = source.retained_bytes();
        let cap = artifact_bytes + snapshot_bytes - 1;
        assert!(artifact_bytes <= cap && snapshot_bytes <= cap);
        let resident_need =
            crate::analyzer::semantic::service::semantic_artifact_retained_bytes(&artifact);
        drop((calibration, artifact, source));
        let mut context = SemanticQueryContext::new(
            &workspace,
            None,
            CodeQuerySemanticLimits {
                max_retained_bytes: cap,
                ..CodeQuerySemanticLimits::default()
            },
        );
        let before = context.call_binding_admission_marker();
        assert_eq!(
            context.materialize(&large).err(),
            Some(ArtifactUnavailable::BUDGET)
        );
        let before = before.finish();
        assert_eq!(
            context.file_admission_needs[&large],
            (resident_need, cap + 1, true)
        );
        assert!(context.skip_oversized_call_binding_file(&large, before));
        assert!(!context.current_budget_exhausted());
        assert!(context.materialize(&project.file("small.go")).is_ok());
        assert!(context.work().budget_exhausted);
        assert!(!context.reuse().is_content());
        drop(context);

        // E fits the artifact, but not artifact plus source. A foreign pin
        // forces fallback; the source cannot turn contention into a skip.
        let pressured = project.workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(
                workspace.retention_budget().process_required_bytes()
                    + resident_need
                    + snapshot_bytes as u64 / 2,
            ),
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let owner = pressured.retention_budget();
        let effective = owner
            .capacity_bytes()
            .saturating_sub(owner.process_required_bytes());
        assert!(resident_need <= effective && effective < resident_need + snapshot_bytes as u64);
        let foreign_pin = brokk_bifrost_core::retention_budget::AllocationCharge::acquire(
            owner,
            (effective - owner.accounted_bytes() - 1) as usize,
        );
        assert!(foreign_pin.is_charged());
        let mut context = SemanticQueryContext::new(
            &pressured,
            None,
            CodeQuerySemanticLimits {
                max_retained_bytes: cap,
                ..CodeQuerySemanticLimits::default()
            },
        );
        let before = context.call_binding_admission_marker();
        assert_eq!(
            context.materialize(&large).err(),
            Some(ArtifactUnavailable::BUDGET)
        );
        let before = before.finish();
        assert_eq!(
            context.file_admission_needs[&large],
            (resident_need, cap + 1, true)
        );
        assert!(!context.skip_oversized_call_binding_file(&large, before));
        assert!(context.current_budget_exhausted());
    }

    #[test]
    fn call_bindings_aborts_for_shared_room_and_work_lane_refusals() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.limits.max_retained_bytes = 512;
        assert!(context.admit_active_retained_bytes(&file, 300));
        let before = context.call_binding_admission_marker();
        context
            .file_admission_needs
            .insert(file.clone(), (300, 300, false));
        assert!(!context.admit_active_retained_bytes(&file, 300));
        let before = before.finish();
        assert!(!context.skip_oversized_call_binding_file(&file, before));
        assert!(context.current_budget_exhausted());

        // Even a proven standalone retained oversize cannot clear another
        // simultaneous work-lane stop.
        context
            .file_admission_needs
            .insert(file.clone(), (600, 600, false));
        assert!(
            context
                .budget
                .admit(SemanticWork {
                    events: usize::MAX,
                    ..SemanticWork::default()
                })
                .is_err()
        );
        context.push_exhausted_diagnostic(
            &file,
            "event work exhausted",
            "semantic/events",
            Some(CodeQueryExhaustedCharge {
                attempted: 2,
                limit: 1,
            }),
        );
        assert!(!context.skip_oversized_call_binding_file(&file, before));
        assert!(context.current_budget_exhausted());
    }

    #[test]
    fn call_bindings_aborts_for_noncapacity_lease_failures() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.limits.max_retained_bytes = 512;
        let before = context.call_binding_admission_marker();
        context
            .file_admission_needs
            .insert(file.clone(), (600, 600, false));
        assert!(!context.admit_active_retained_bytes(&file, 600));
        context.push_lease_refusal(&file, SemanticArtifactLeaseError::WrongScope);
        let before = before.finish();
        assert!(!context.skip_oversized_call_binding_file(&file, before));
        assert!(context.current_budget_exhausted());
    }

    #[test]
    #[hardwon("#21670: query-local artifact hits must populate later construction snapshots")]
    fn cached_materialization_records_later_snapshot_peak() {
        use brokk_bifrost_core::execution_memory_budget::ExecutionMemoryBudget;
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let memory = context
            .budget
            .execution_memory()
            .cloned()
            .expect("query execution memory");
        let (artifact, _, _) = context.materialize(&file).expect("cold materialization");
        let expected = artifact.construction_peak();
        assert!(expected > 0);
        for outcome_hit in [false, true] {
            let snapshot = context.budget.replay_snapshot();
            let scope = memory.begin_scope_peak();
            if outcome_hit {
                assert!(
                    context
                        .materialized_outcome(&file)
                        .unwrap()
                        .available_value()
                        .is_some()
                );
            } else {
                context.materialize(&file).expect("query-local hit");
            }
            let receipt = context.budget.construction_receipt_since(&snapshot);
            assert!(receipt.entries.iter().any(|entry| entry.key_fingerprint
                == *artifact.construction_peak_key().as_bytes()
                && entry.construction_peak == expected));
            assert_eq!(scope.additional_bytes(), usize::try_from(expected).unwrap());
            let warm = ExecutionMemoryBudget::unlimited();
            let warm_scope = warm.begin_scope_peak();
            warm.record_scoped_construction_receipt(&receipt);
            assert_eq!(warm_scope.additional_bytes(), scope.additional_bytes());
        }
    }

    #[test]
    #[hardwon("#21670: a refused cached artifact must remain unproven in a later scope")]
    fn cached_materialization_refusal_marks_later_snapshot_unproven() {
        let project = InlineTestProject::with_language(Language::Python)
            .file("main.py", "def subject():\n    pass\n")
            .build();
        let workspace = project.certified_workspace_analyzer(AnalyzerConfig {
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        });
        let file = project.file("main.py");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let memory = context
            .budget
            .execution_memory()
            .cloned()
            .expect("query execution memory");
        let (artifact, _, _) = context.materialize(&file).expect("cold fallback");
        assert!(crate::analyzer::semantic::artifact_resident_refused(
            &artifact
        ));
        for outcome_hit in [false, true] {
            let snapshot = context.budget.replay_snapshot();
            let scope = memory.begin_scope_peak();
            if outcome_hit {
                assert!(
                    context
                        .materialized_outcome(&file)
                        .unwrap()
                        .available_value()
                        .is_some()
                );
            } else {
                context.materialize(&file).expect("cached fallback");
            }
            assert!(scope.replay_unproven());
            assert!(
                context
                    .budget
                    .construction_receipt_since(&snapshot)
                    .unproven
            );
        }
    }

    #[test]
    fn standalone_resident_refusal_omits_uncounted_telemetry() {
        use brokk_bifrost_core::analyzer::carried_context::current_evaluation;
        use brokk_bifrost_core::retention_budget::{AllocationCharge, RetentionBudget};
        let (project, workspace) = receipt_workspace();
        assert!(current_evaluation().is_none());
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let resident_refusals = context.current_resident_refusal_scope();
        let _resident_refusals = resident_refusals.install();
        let charge = AllocationCharge::acquire(&RetentionBudget::new(0), 1);
        assert!(!charge.is_charged());
        assert!(resident_refusals.refused());
        assert!(current_evaluation().is_none());
        let stopped = project.file("stopped.go");
        context.cache_materialization(
            stopped.clone(),
            CachedSemanticMaterialization::RetainedBudgetExhausted,
        );
        assert_eq!(
            context.materialized_outcome(&stopped).err(),
            Some(ArtifactUnavailable::BUDGET)
        );
        let diagnostics = context.take_diagnostics();
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code
                    == CodeQueryDiagnosticCode::SemanticBudgetExhausted)
        );
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| !diagnostic.message.contains("resident_refusals="))
        );
        assert!(current_evaluation().is_none());
    }

    #[test]
    fn two_contexts_share_resident_refusal_reporting_across_steps() {
        let (_project, workspace) = receipt_workspace();
        let evaluation =
            Arc::new(brokk_bifrost_core::analyzer::carried_context::EvaluationExecution::default());
        let _evaluation = evaluation.install();
        let mut first =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        evaluation.record_resident_refusal();
        // A later pipeline step creates another context on the same evaluation.
        let mut second =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        for _step in 0..3 {
            first.take_diagnostics();
            second.take_diagnostics();
        }
        assert_eq!(evaluation.resident_refusals(), 1);
        assert_eq!(evaluation.take_resident_refusal_delta(), 0);
    }

    #[test]
    fn artifact_window_expands_grants_for_target_artifacts() {
        let calls = "    sink()\n".repeat(64);
        let source = format!("package subject\nfunc sink() {{}}\nfunc subject() {{\n{calls}}}\n");
        let target_calls = "    sink()\n".repeat(32);
        let target_source =
            format!("package subject\nfunc sink() {{}}\nfunc subject() {{\n{target_calls}}}\n");
        let project = InlineTestProject::with_language(Language::Go)
            .file("window.go", source)
            .file("target.go", target_source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            // This test exercises lane-owned artifact bytes and grant rollback.
            retention_budget_bytes: Some(0),
            ..AnalyzerConfig::default()
        });
        let window_file = project.file("window.go");
        let target_file = project.file("target.go");
        let limits = CodeQuerySemanticLimits {
            max_retained_bytes: 7 * 256 * 1024,
            ..CodeQuerySemanticLimits::default()
        };
        let mut context = SemanticQueryContext::new(&workspace, None, limits);
        let default_grant = context.budget.limits().events;
        context.start_artifact_window(window_file.clone());
        let (artifact, _, _) = context
            .materialize(&window_file)
            .expect("window file fits its own expanded grant");
        let window_events = artifact.work().events;
        assert!(window_events > 0);
        assert_eq!(
            context.budget.limits().events,
            default_grant + window_events
        );
        drop(artifact);
        let (target, _, _) = context.materialize(&target_file).unwrap_or_else(|_| {
            panic!(
                "target artifact should fit the byte cap: {:?}",
                context.diagnostics
            )
        });
        assert!(target.work().events > 0);
        assert_eq!(
            context.budget.limits().events,
            default_grant + window_events + target.work().events
        );
        drop(target);
        assert!(!context.budget_exhausted);
        let fitting_bytes = context.physical_retained_bytes();
        context.release_artifact_window();
        assert_eq!(context.budget.limits().events, default_grant);

        let limits = CodeQuerySemanticLimits {
            max_retained_bytes: fitting_bytes - 1,
            ..CodeQuerySemanticLimits::default()
        };
        let mut refusing = SemanticQueryContext::new(&workspace, None, limits);
        refusing.start_artifact_window(window_file.clone());
        let source = refusing
            .materialize(&window_file)
            .expect("source fits byte cap");
        drop(source);
        let before_refusal = refusing.budget.remaining();
        assert!(refusing.materialize(&target_file).is_err());
        assert!(
            refusing.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                    && diagnostic.message.contains("retained_bytes")
            }),
            "{:?}",
            refusing.diagnostics
        );
        let after_refusal = refusing.budget.remaining();
        assert_eq!(after_refusal.events, before_refusal.events);
        assert_eq!(
            after_refusal.source_mappings,
            before_refusal.source_mappings
        );
        refusing.release_artifact_window();
    }

    #[test]
    fn artifact_window_keeps_explicit_row_grants() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let limits = CodeQuerySemanticLimits {
            rows_per_dimension: Some(CodeQuerySemanticRowLimits::from_rows(|_| 1)),
            ..Default::default()
        };
        let mut context = SemanticQueryContext::new(&workspace, None, limits);
        context.start_artifact_window(file.clone());
        assert!(context.materialize(&file).is_err());
        assert_eq!(context.budget.limits().events, 1);
        context.release_artifact_window();
        assert_eq!(context.budget.limits().events, 1);
    }

    const PREPARED_DISPATCH_SOURCE: &str =
        "package subject\n\nfunc target() {}\nfunc caller() { target() }\n";

    fn dispatch_call_range(source: &str, line: usize) -> crate::analyzer::Range {
        let start = source
            .rfind("target()")
            .expect("fixture caller contains its target invocation");
        crate::analyzer::Range {
            start_byte: start,
            end_byte: start + "target()".len(),
            start_line: line,
            end_line: line,
        }
    }

    fn prepared_dispatch_workspace() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", PREPARED_DISPATCH_SOURCE)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        (project, workspace)
    }

    fn prepared_dispatch_call_range() -> crate::analyzer::Range {
        dispatch_call_range(PREPARED_DISPATCH_SOURCE, 3)
    }

    const CROSS_FILE_DISPATCH_CALLER: &str = "package subject\n\nfunc caller() { target() }\n";
    const CROSS_FILE_DISPATCH_TARGET: &str = "package subject\n\nfunc target() {}\n";

    fn cross_file_dispatch_workspace() -> (BuiltInlineTestProject, WorkspaceAnalyzer) {
        let project = InlineTestProject::with_language(Language::Go)
            .file("caller.go", CROSS_FILE_DISPATCH_CALLER)
            .file("target.go", CROSS_FILE_DISPATCH_TARGET)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        (project, workspace)
    }

    fn cross_file_dispatch_call_range() -> crate::analyzer::Range {
        dispatch_call_range(CROSS_FILE_DISPATCH_CALLER, 2)
    }

    fn continuation_context<'a>(
        workspace: &'a WorkspaceAnalyzer,
        parent_semantic: &SemanticBudget,
        parent_execution: &SemanticExecutionBudget,
        limits: CodeQuerySemanticLimits,
    ) -> SemanticQueryContext<'a> {
        let leases = SemanticArtifactLeaseSet::new(limits.max_retained_bytes);
        continuation_context_with_leases(
            workspace,
            parent_semantic,
            parent_execution,
            limits,
            &leases,
        )
    }

    fn continuation_context_with_leases<'a>(
        workspace: &'a WorkspaceAnalyzer,
        parent_semantic: &SemanticBudget,
        parent_execution: &SemanticExecutionBudget,
        limits: CodeQuerySemanticLimits,
        leases: &SemanticArtifactLeaseSet,
    ) -> SemanticQueryContext<'a> {
        let parent_scope = parent_semantic.scope_snapshot();
        let (execution_before, execution_child) =
            parent_execution.fork_with_materialized_file_limit(limits.max_materialized_files);
        SemanticQueryContext::new_with_parent_scope(
            workspace,
            None,
            limits,
            super::super::CodeQueryTypestateLimits::default(),
            super::super::CodeQueryValueFlowLimits::default(),
            super::super::CodeQueryTaintLimits::default(),
            0,
            None,
            SemanticModelInput::capture(workspace.analyzer()),
            None,
            None,
            &parent_scope,
            parent_semantic.remaining(),
            super::super::CodeQueryRootAllotment::from_execution_limits(
                &super::super::CodeQueryExecutionLimits {
                    semantic: limits,
                    ..Default::default()
                },
            ),
            execution_before,
            execution_child,
            leases.snapshot(),
            ExecutionMemoryBudget::unlimited(),
        )
    }

    #[test]
    fn query_and_continuation_contexts_attach_execution_memory() {
        let (_project, workspace) = receipt_workspace();
        let limits = CodeQuerySemanticLimits::default();
        let query = SemanticQueryContext::new(&workspace, None, limits);
        assert!(Arc::ptr_eq(
            query.budget.execution_memory().expect("query memory"),
            &query.memory_budget
        ));
        let parent = SemanticBudget::default();
        let execution = SemanticExecutionBudget::new(1);
        let child = continuation_context(&workspace, &parent, &execution, limits);
        assert!(Arc::ptr_eq(
            child
                .budget
                .execution_memory()
                .expect("continuation memory"),
            &child.memory_budget
        ));
    }

    #[test]
    fn ordinary_result_contract_windows_discard_complete_artifacts_between_windows() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        assert!(!context.promote_artifact_windows);

        for _ in 0..2 {
            assert!(context.can_start_artifact_windows());
            context.start_artifact_window(file.clone());
            let materialized = context
                .materialize(&file)
                .expect("ordinary result-contract window materializes");
            drop(materialized);
            context.retain_artifact_window_dependencies();
            context.release_artifact_window();
            assert_eq!(
                context.artifact_leases.retained_bytes(),
                0,
                "ordinary queries discard even policy-relevant window leases"
            );
        }
        assert!(context.into_receipt().is_none());
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon("#18728: evicted C++ RQL dispatch batches were rebuilt")]
    fn prepared_source_dispatch_cpp_eviction_uses_scalar_18728() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::dispatch_batch_sizes;
        let source = "void first(); void second(); void caller() { first(); second(); }";
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("sample.cpp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("sample.cpp");
        let span = |text: &str| {
            let start = source.rfind(text).unwrap();
            crate::analyzer::Range {
                start_byte: start,
                end_byte: start + text.len(),
                start_line: 0,
                end_line: 0,
            }
        };
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.start_artifact_window(file.clone());
        let before = dispatch_batch_sizes().len();
        context.dispatch_at_source_with_cause(&file, span("first()"));
        assert_eq!(&dispatch_batch_sizes()[before..], &[2]);
        context.evict_prepared_source_dispatch();
        assert!(context.cpp_batch_loss.contains(&file));
        context.dispatch_at_source_with_cause(&file, span("second()"));
        assert_eq!(&dispatch_batch_sizes()[before..], &[2, 1]);
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: evicted index-only C++ dispatch sessions rebuilt their index"
    )]
    fn prepared_source_dispatch_cpp_index_eviction_uses_scalar_18728() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            cpp_index_visits, dispatch_batch_sizes, with_cpp_omitted_site,
        };
        let source = "void first(); void second(); void caller() { first(); second(); }";
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("sample.cpp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("sample.cpp");
        let span = |text: &str| {
            let start = source.rfind(text).unwrap();
            crate::analyzer::Range {
                start_byte: start,
                end_byte: start + text.len(),
                start_line: 0,
                end_line: 0,
            }
        };
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.start_artifact_window(file.clone());
        let before = dispatch_batch_sizes().len();
        with_cpp_omitted_site(span("first()").start_byte, || {
            context.dispatch_at_source_with_cause(&file, span("first()"));
        });
        assert_eq!(&dispatch_batch_sizes()[before..], &[1]);
        let visits = cpp_index_visits();
        assert!(visits > 0);
        context.evict_prepared_source_dispatch();
        assert!(context.cpp_batch_loss.contains(&file));
        context.dispatch_at_source_with_cause(&file, span("second()"));
        assert_eq!(&dispatch_batch_sizes()[before..], &[1, 1]);
        assert_eq!(
            cpp_index_visits(),
            visits,
            "reopened session must not rebuild the index"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: a C++ batch evicted other RQL sessions before releasing optional memory"
    )]
    fn prepared_dispatch_cpp_drops_batch_before_other_sessions_18728() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::dispatch_batch_sizes;

        let source = "void first(); void second(); void caller() { first(); second(); }";
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("a.cpp", source)
            .file("b.cpp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let a = project.file("a.cpp");
        let b = project.file("b.cpp");
        let start = source.rfind("first()").unwrap();
        let span = crate::analyzer::Range {
            start_byte: start,
            end_byte: start + "first()".len(),
            start_line: 0,
            end_line: 0,
        };
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let before = dispatch_batch_sizes().len();
        context.dispatch_at_source_with_cause(&a, span);
        context.dispatch_at_source_with_cause(&b, span);
        assert_eq!(&dispatch_batch_sizes()[before..], &[2, 2]);
        let current = context
            .take_prepared_source_dispatch(&b)
            .expect("second session");
        let syntax = current.session.retained_syntax_bytes();
        assert!(current.retained_bytes > syntax);
        assert!(
            context.active_retained_bytes > 0,
            "first session is retained"
        );

        // The shared reservation fits the first session and this session's syntax,
        // but not the current batch. The separate byte limit remains unconstrained.
        let memory = ExecutionMemoryBudget::new(context.active_retained_bytes + syntax, None);
        let mut reservation = MemoryReservation::new(memory.clone());
        reservation.reserve(context.active_retained_bytes).unwrap();
        context.active_reservation = reservation;
        context.memory_budget = memory;
        context.try_retain_prepared_source_dispatch(b.clone(), current.session, Some(syntax));

        assert!(context.cpp_batch_loss.contains(&b));
        context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                assert!(entries.iter().any(|entry| entry.file == a));
                let current = entries
                    .iter()
                    .find(|entry| entry.file == b)
                    .expect("syntax retained");
                assert_eq!(current.retained_bytes, syntax);
                assert_eq!(current.retained_bytes, current.session.retained_bytes());
            },
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: oversized dispatch syntax evicted other RQL sessions"
    )]
    fn prepared_dispatch_byte_limit_preserves_other_sessions_18728() {
        let source = "void first(); void second(); void caller() { first(); second(); }";
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("a.cpp", source)
            .file("b.cpp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let a = project.file("a.cpp");
        let b = project.file("b.cpp");
        let start = source.rfind("first()").unwrap();
        let span = crate::analyzer::Range {
            start_byte: start,
            end_byte: start + "first()".len(),
            start_line: 0,
            end_line: 0,
        };
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.dispatch_at_source_with_cause(&a, span);
        context.dispatch_at_source_with_cause(&b, span);
        let current = context
            .take_prepared_source_dispatch(&b)
            .expect("second session");
        let syntax = current.session.retained_syntax_bytes();
        assert!(current.retained_bytes > syntax);
        context.limits.max_retained_bytes = context.physical_retained_bytes() + syntax - 1;
        context.try_retain_prepared_source_dispatch(b.clone(), current.session, Some(syntax));
        context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                assert!(entries.iter().any(|entry| entry.file == a));
                assert!(entries.iter().all(|entry| entry.file != b));
            },
        );
        assert!(context.cpp_batch_loss.contains(&b));
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: an index-only C++ prefetch evicted reusable RQL syntax"
    )]
    fn prepared_dispatch_cpp_drops_index_before_other_sessions_18728() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            cpp_index_visits, dispatch_batch_sizes, with_cpp_omitted_site,
        };

        let source = "void first(); void second(); void caller() { first(); second(); }";
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("a.cpp", source)
            .file("b.cpp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let a = project.file("a.cpp");
        let b = project.file("b.cpp");
        let start = source.rfind("first()").unwrap();
        let span = crate::analyzer::Range {
            start_byte: start,
            end_byte: start + "first()".len(),
            start_line: 0,
            end_line: 0,
        };
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        let before = dispatch_batch_sizes().len();
        context.dispatch_at_source_with_cause(&a, span);
        with_cpp_omitted_site(span.start_byte, || {
            context.dispatch_at_source_with_cause(&b, span);
        });
        let visits = cpp_index_visits();
        assert!(visits > 0);
        assert_eq!(&dispatch_batch_sizes()[before..], &[2, 1]);
        let current = context
            .take_prepared_source_dispatch(&b)
            .expect("second session");
        let syntax = current.session.retained_syntax_bytes();
        assert!(current.retained_bytes > syntax);
        assert!(
            context.active_retained_bytes > 0,
            "first session is retained"
        );

        // The shared reservation fits the first session and this session's syntax,
        // but not the current index and preparation receipt. The separate byte limit remains unconstrained.
        let memory = ExecutionMemoryBudget::new(context.active_retained_bytes + syntax, None);
        let mut reservation = MemoryReservation::new(memory.clone());
        reservation.reserve(context.active_retained_bytes).unwrap();
        context.active_reservation = reservation;
        context.memory_budget = memory;
        context.try_retain_prepared_source_dispatch(b.clone(), current.session, Some(syntax));

        assert!(context.cpp_batch_loss.contains(&b));
        context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                assert!(entries.iter().any(|entry| entry.file == a));
                let current = entries
                    .iter()
                    .find(|entry| entry.file == b)
                    .expect("syntax retained");
                assert_eq!(current.retained_bytes, syntax);
                assert_eq!(current.retained_bytes, current.session.retained_bytes());
            },
        );
        context.dispatch_at_source_with_cause(&b, span);
        assert_eq!(&dispatch_batch_sizes()[before..], &[2, 1, 1]);
        assert_eq!(
            cpp_index_visits(),
            visits,
            "released index must not be rebuilt"
        );
    }

    #[test]
    #[brokk_bifrost_test_macros::hardwon(
        "#18728: a C++ batch displaced reusable RQL syntax when only the batch exceeded retention"
    )]
    fn prepared_dispatch_cpp_drops_batch_keeps_syntax_18728() {
        use brokk_bifrost_analysis::analyzer::usages::get_definition::test_support::{
            dispatch_batch_sizes, dispatch_parse_count,
        };
        let source = "void first(); void second(); void caller() { first(); second(); }";
        let project = InlineTestProject::with_language(Language::Cpp)
            .file("sample.cpp", source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("sample.cpp");
        let span = |text: &str| {
            let start = source.rfind(text).unwrap();
            crate::analyzer::Range {
                start_byte: start,
                end_byte: start + text.len(),
                start_line: 0,
                end_line: 0,
            }
        };
        let mut calibration =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        calibration.start_artifact_window(file.clone());
        calibration.dispatch_at_source_with_cause(&file, span("first()"));
        let (full, syntax) = calibration.prepared_source_dispatch.read(
            &memo_attribution(calibration.workspace.analyzer()),
            |entries| {
                let cached = entries
                    .last()
                    .expect("C++ dispatch retained for calibration");
                (
                    cached.retained_bytes,
                    cached.session.retained_syntax_bytes(),
                )
            },
        );
        assert!(full > syntax);
        let mandatory = calibration.physical_retained_bytes() - full;
        calibration.release_artifact_window();
        let parent = SemanticBudget::default();
        let execution =
            SemanticExecutionBudget::new(CodeQuerySemanticLimits::default().max_materialized_files);
        let limits = CodeQuerySemanticLimits {
            max_retained_bytes: mandatory + syntax,
            ..CodeQuerySemanticLimits::default()
        };
        let mut context = continuation_context(&workspace, &parent, &execution, limits);
        context.start_artifact_window(file.clone());
        let before = dispatch_batch_sizes().len();
        let parses = dispatch_parse_count();
        context.dispatch_at_source_with_cause(&file, span("first()"));
        assert_eq!(&dispatch_batch_sizes()[before..], &[2]);
        assert!(context.cpp_batch_loss.contains(&file));
        context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                let cached = entries.last().expect("syntax fits after dropping batch");
                assert_eq!(cached.retained_bytes, cached.session.retained_bytes());
                assert_eq!(
                    cached.retained_bytes,
                    cached.session.retained_syntax_bytes()
                );
            },
        );
        assert_eq!(dispatch_parse_count() - parses, 1);
        context.dispatch_at_source_with_cause(&file, span("second()"));
        assert_eq!(&dispatch_batch_sizes()[before..], &[2, 1]);
        assert_eq!(
            dispatch_parse_count() - parses,
            1,
            "retained syntax must not be reparsed"
        );
        context.prepared_source_dispatch.read(
            &memo_attribution(context.workspace.analyzer()),
            |entries| {
                let cached = entries.last().expect("syntax remains retained");
                assert_eq!(cached.retained_bytes, cached.session.retained_bytes());
            },
        );
    }

    #[test]
    #[hardwon("#13148: interrupted dispatch target projection was mislabeled as a content gap")]
    fn interrupted_dispatch_targets_preserve_operational_cause() {
        let (project, workspace) = prepared_dispatch_workspace();
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        // Force the initial lease gate used before source dispatch begins.
        context.initial_artifact_lease_error = Some(SemanticArtifactLeaseError::WrongScope);
        let rows = super::super::dispatch::dispatch_expansions_for_input(
            workspace.analyzer(),
            &mut context,
            &[],
            &file,
            prepared_dispatch_call_range(),
            None,
            true,
            None,
        );
        assert!(
            rows.is_empty(),
            "a refused materialization cannot publish target rows"
        );
        let diagnostics = context.take_diagnostics();
        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                    && diagnostic.incompleteness
                        == Incompleteness::Operational(DerivationExecutionCause::Budget)
                    && diagnostic
                        .message
                        .contains("dispatch targets are incomplete")
            }),
            "the target projection must retain the operational budget cause: {diagnostics:#?}"
        );
        assert!(
            !diagnostics.iter().any(|diagnostic| diagnostic
                .message
                .contains("dispatch targets omit an unresolved")),
            "an interrupted dispatch has not established a content residual: {diagnostics:#?}"
        );
    }

    #[test]
    fn prepared_dispatch_retention_fits_refuses_and_rolls_back_without_semantic_failure() {
        let (project, workspace) = prepared_dispatch_workspace();
        let file = project.file("subject.go");
        let call_range = prepared_dispatch_call_range();

        let mut calibration =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        calibration.start_artifact_window(file.clone());
        let calibration_answer = calibration
            .dispatch_at_source_with_cause(&file, call_range)
            .0;
        assert_eq!(
            calibration_answer.outcome, "resolved",
            "{calibration_answer:#?}"
        );
        let prepared_bytes = calibration.prepared_source_dispatch.account(|entries| {
            entries
                .last()
                .expect("the default cap retains calibrated dispatch syntax")
                .retained_bytes
        });
        let mandatory_bytes = calibration
            .physical_retained_bytes()
            .checked_sub(prepared_bytes)
            .expect("prepared syntax is part of the calibrated total");
        assert!(mandatory_bytes > 0);
        assert!(prepared_bytes > 0);
        calibration.release_artifact_window();
        assert_eq!(calibration.physical_retained_bytes(), 0);

        // These cases calibrate physical retention only. A standalone context
        // derives its semantic row and source limits from max_retained_bytes,
        // so tightening that cap would also change the provider answer under
        // test. Keep full semantic authority while independently narrowing the
        // child lease window, as production continuations do.
        let parent_semantic = SemanticBudget::default();
        let parent_execution =
            SemanticExecutionBudget::new(CodeQuerySemanticLimits::default().max_materialized_files);

        let fitting_limits = CodeQuerySemanticLimits {
            max_retained_bytes: mandatory_bytes + prepared_bytes,
            ..CodeQuerySemanticLimits::default()
        };
        let mut fitting = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            fitting_limits,
        );
        fitting.start_artifact_window(file.clone());
        let fitting_answer = fitting.dispatch_at_source_with_cause(&file, call_range).0;
        assert_eq!(fitting_answer.outcome, "resolved", "{fitting_answer:#?}");
        assert_eq!(fitting_answer.call_site_count, 1);
        assert!(!fitting_answer.arms.is_empty());
        let fitting_targets = fitting_answer
            .arms
            .iter()
            .map(|arm| arm.target_id.clone())
            .collect::<Vec<_>>();
        fitting.prepared_source_dispatch.account(|entries| {
            let prepared = entries
                .last()
                .expect("an exactly fitting window retains its parsed dispatch session");
            assert_eq!(prepared.retained_bytes, prepared_bytes);
            assert_eq!(prepared.session.retained_bytes(), prepared.retained_bytes);
            prepared.retained_bytes
        });
        assert_eq!(
            fitting.physical_retained_bytes(),
            mandatory_bytes + prepared_bytes
        );
        assert!(
            fitting
                .artifact_window
                .as_ref()
                .expect("dispatch keeps its file window open")
                .overflow()
                .is_none()
        );
        fitting.release_artifact_window();
        assert_eq!(fitting.physical_retained_bytes(), 0);

        let refusing_limits = CodeQuerySemanticLimits {
            max_retained_bytes: mandatory_bytes + prepared_bytes - 1,
            ..CodeQuerySemanticLimits::default()
        };
        let mut refusing = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            refusing_limits,
        );
        refusing.start_artifact_window(file.clone());
        let refusing_answer = refusing.dispatch_at_source_with_cause(&file, call_range).0;
        assert_eq!(refusing_answer.outcome, fitting_answer.outcome);
        assert_eq!(refusing_answer.coverage, fitting_answer.coverage);
        assert_eq!(
            refusing_answer.call_site_count,
            fitting_answer.call_site_count
        );
        assert_eq!(
            refusing_answer
                .arms
                .iter()
                .map(|arm| arm.target_id.clone())
                .collect::<Vec<_>>(),
            fitting_targets,
            "the optional-retention refusal falls back to the same one-shot answer"
        );
        assert!(refusing.prepared_source_dispatch.read(
            &memo_attribution(refusing.workspace.analyzer()),
            |entries| entries.is_empty()
        ));
        assert_eq!(
            refusing.physical_retained_bytes(),
            mandatory_bytes,
            "a refused accelerator retains no syntax allocation"
        );
        assert!(
            refusing
                .artifact_window
                .as_ref()
                .expect("optional-cache refusal keeps its ordinary file window")
                .overflow()
                .is_none(),
            "optional reservation refusal must not poison the semantic window"
        );
        assert!(refusing.take_diagnostics().is_empty());
        refusing.release_artifact_window();
        assert_eq!(refusing.physical_retained_bytes(), 0);

        let mut no_call =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        no_call.start_artifact_window(file.clone());
        let no_call_answer = no_call.dispatch_at_source_with_cause(
            &file,
            crate::analyzer::Range {
                start_byte: 0,
                end_byte: "package".len(),
                start_line: 0,
                end_line: 0,
            },
        );
        assert_eq!(no_call_answer.0.outcome, "unknown", "{no_call_answer:#?}");
        assert!(
            no_call
                .prepared_source_dispatch
                .read(&memo_attribution(no_call.workspace.analyzer()), |entries| {
                    entries.is_empty()
                })
        );
        assert_eq!(
            no_call.physical_retained_bytes(),
            mandatory_bytes,
            "a non-call range drops its transient syntax session"
        );
        assert!(
            no_call
                .artifact_window
                .as_ref()
                .expect("non-call lookup retains the ordinary artifact window")
                .overflow()
                .is_none()
        );
        no_call.release_artifact_window();
        assert_eq!(no_call.physical_retained_bytes(), 0);
    }

    #[test]
    #[hardwon("#15733: review: a partially selected procedure produced complete guarded-path rows")]
    fn guarded_paths_partial_selection_opens_local_and_composed_rows() {
        use super::super::results::{
            GuardedPathDirection, GuardedPathEventFilter, GuardedPathOpenKind,
        };
        use super::super::{
            CodeQueryExecutionBudget, CodeQueryExecutionLimits, PipelineValue,
            SemanticPipelineValue,
        };
        use crate::analyzer::QueryScope;
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", "package subject\nfunc hit() {}\nfunc helper() { hit() }\nfunc subject() { helper() }\n")
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = project.file("subject.go");
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.materialize(&file).expect("real admitted artifact");
        // Match prepared_dispatch_hit_replays_partial_artifact_without_materializing_again:
        // retain real IR and admission while changing its producer outcome.
        let Some(CachedSemanticMaterialization::Outcome { outcome, .. }) =
            context.cache.get_mut(&file).map(|record| &mut record.value)
        else {
            panic!("expected admitted artifact");
        };
        *outcome = SemanticOutcome::Unproven {
            partial: Arc::clone(outcome.available_value().unwrap()),
            work: SemanticWork::default(),
        };
        let (artifact, source, quality) =
            context.materialize(&file).expect("usable partial artifact");
        let handle = artifact
            .procedures()
            .iter()
            .find(|procedure| {
                procedure.locator().declaration().last_segment_name() == Some("subject")
            })
            .and_then(|procedure| artifact.procedure_handle(procedure.id()))
            .unwrap();
        // Later materializations are complete, so composed rows must inherit
        // the original seed frame's partial selection, not a callee's gap.
        let Some(CachedSemanticMaterialization::Outcome { outcome, .. }) =
            context.cache.get_mut(&file).map(|record| &mut record.value)
        else {
            panic!("expected admitted artifact");
        };
        *outcome = SemanticOutcome::Complete {
            value: Arc::clone(&artifact),
            work: SemanticWork::default(),
        };
        let procedure = SemanticProcedureValue {
            handle,
            file,
            source,
            quality,
        };
        let reason = procedure
            .exact_selection_incomplete_reason()
            .expect("partial selection reason");
        let seed = PipelineValue::Semantic(SemanticPipelineValue::Procedure(Box::new(procedure)));
        let mut diagnostics = Vec::new();
        let rows = super::super::guarded_paths::execute_guarded_paths(
            workspace.analyzer(),
            scope.token(),
            Some(&workspace),
            Some(&mut context),
            &mut super::super::flow_state::FlowStateTraversalCache::default(),
            &mut CodeQueryExecutionBudget::default(),
            CodeQueryExecutionLimits::default(),
            None,
            &mut diagnostics,
            &mut super::super::guarded_paths::DiagnosticSink::default(),
            &seed,
            GuardedPathDirection::Outgoing,
            GuardedPathEventFilter::Call,
            1,
        );
        assert!(!rows.is_empty(), "{diagnostics:#?}");
        let mut composed = false;
        for value in rows {
            let PipelineValue::GuardedPath(value) = value else {
                panic!("expected guarded path")
            };
            composed |= !value.row.calls.is_empty();
            assert!(!value.row.complete, "{:#?}", value.row);
            assert!(
                value
                    .row
                    .open
                    .iter()
                    .any(|open| open.kind == GuardedPathOpenKind::SemanticGap
                        && open.detail == reason),
                "{:#?}",
                value.row
            );
        }
        assert!(composed, "fixture must exercise a caller frame");
    }

    #[test]
    #[hardwon("#15315: a prepared dispatch hit must replay the file's artifact completeness")]
    fn prepared_dispatch_hit_replays_partial_artifact_without_materializing_again() {
        let (project, workspace) = prepared_dispatch_workspace();
        let file = project.file("subject.go");
        let range = prepared_dispatch_call_range();
        let mut context =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        context.start_artifact_window(file.clone());
        context.materialize(&file).expect("fixture materializes");

        // Give the existing, admitted artifact a partial producer outcome.
        // The real prepared dispatcher can still answer the call range.
        let Some(CachedSemanticMaterialization::Outcome { outcome, .. }) =
            context.cache.get_mut(&file).map(|record| &mut record.value)
        else {
            panic!("expected the admitted file");
        };
        *outcome = SemanticOutcome::Unproven {
            partial: Arc::clone(outcome.available_value().unwrap()),
            work: SemanticWork::default(),
        };
        let artifact_gap = |diagnostic: &CodeQueryDiagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticAnalysisPartial
                && diagnostic.message.contains("unproven partial artifact")
        };
        let (cold, _) = context.dispatch_at_source_with_cause(&file, range);
        assert_eq!(cold.call_site_count, 1, "{cold:#?}");
        let diagnostics = context.take_diagnostics();
        assert!(diagnostics.iter().any(artifact_gap), "{diagnostics:#?}");
        assert_eq!(
            context
                .prepared_source_dispatch
                .account(|sessions| sessions.len()),
            1,
            "the warm call must take a retained prepared session"
        );

        let attempts = context.attempts;
        let materialization_hits = context.cache_hits;
        let (hit, _) = context.dispatch_at_source_with_cause(&file, range);
        assert_eq!(hit.outcome, cold.outcome);
        assert_eq!(hit.call_site_count, cold.call_site_count);
        assert_eq!(context.attempts, attempts, "no second materialization");
        assert_eq!(
            context.cache_hits, materialization_hits,
            "no materialize fallback"
        );
        let diagnostics = context.take_diagnostics();
        assert!(diagnostics.iter().any(artifact_gap), "{diagnostics:#?}");
    }

    #[test]
    fn optional_dispatch_syntax_yields_to_mandatory_cross_file_target_leases() {
        let (project, workspace) = cross_file_dispatch_workspace();
        crate::structural::search::tests::ensure_test_semantic_ir(&workspace);
        let caller = project.file("caller.go");
        let call_range = cross_file_dispatch_call_range();

        let mut root_calibration =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        root_calibration.start_artifact_window(caller.clone());
        root_calibration
            .materialize(&caller)
            .expect("caller artifact calibrates the mandatory root footprint");
        let root_bytes = root_calibration.physical_retained_bytes();
        root_calibration.release_artifact_window();

        let mut calibration =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        calibration.start_artifact_window(caller.clone());
        let answer = calibration
            .dispatch_at_source_with_cause(&caller, call_range)
            .0;
        assert_eq!(answer.outcome, "resolved", "{answer:#?}");
        let expected_coverage = answer.coverage;
        let expected_targets = answer
            .arms
            .iter()
            .map(|arm| (arm.target_id.clone(), arm.boundary_kind))
            .collect::<Vec<_>>();
        assert!(!expected_targets.is_empty());
        let expected_unnamed_boundaries = answer.unnamed_boundaries.clone();
        let (prepared_session_bytes, prepared_syntax_bytes) =
            calibration.prepared_source_dispatch.read(
                &memo_attribution(calibration.workspace.analyzer()),
                |entries| {
                    let prepared = entries
                        .last()
                        .expect("the default cap retains the cross-file caller syntax");
                    assert_eq!(prepared.session.retained_bytes(), prepared.retained_bytes);
                    (
                        prepared.retained_bytes,
                        prepared.session.retained_syntax_bytes(),
                    )
                },
            );
        let mandatory_bytes = calibration
            .physical_retained_bytes()
            .checked_sub(prepared_session_bytes)
            .expect("prepared dispatch session is part of the calibrated total");
        assert!(
            mandatory_bytes > root_bytes,
            "cross-file dispatch adds a mandatory target artifact lease"
        );
        calibration.release_artifact_window();

        // The fitting cap must bound the syntax that remains after
        // discard_optional_retention(), not the full session footprint that
        // includes optional caches such as retained callee outcomes.
        let fitting_cap = mandatory_bytes.max(root_bytes.saturating_add(prepared_syntax_bytes));
        assert!(
            root_bytes.saturating_add(prepared_syntax_bytes) <= fitting_cap,
            "the old eager syntax reservation would have fit before target dispatch"
        );
        assert!(
            fitting_cap < mandatory_bytes.saturating_add(prepared_syntax_bytes),
            "the complete mandatory dependency set leaves no room for retained syntax"
        );
        // The replay varies only the physical lease cap. Do not let the
        // standalone-context heuristic derive smaller semantic work lanes from
        // that same number and confound target resolution with lease admission.
        let parent_semantic = SemanticBudget::default();
        let parent_execution =
            SemanticExecutionBudget::new(CodeQuerySemanticLimits::default().max_materialized_files);
        let fitting_limits = CodeQuerySemanticLimits {
            max_retained_bytes: fitting_cap,
            ..CodeQuerySemanticLimits::default()
        };
        let mut fitting = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            fitting_limits,
        );
        fitting.start_artifact_window(caller.clone());
        let fitting_answer = fitting.dispatch_at_source_with_cause(&caller, call_range).0;
        assert_eq!(fitting_answer.outcome, "resolved", "{fitting_answer:#?}");
        assert_eq!(fitting_answer.coverage, expected_coverage);
        assert_eq!(fitting_answer.coverage, CandidateCoverage::Exhaustive);
        assert_eq!(
            fitting_answer
                .arms
                .iter()
                .map(|arm| (arm.target_id.clone(), arm.boundary_kind))
                .collect::<Vec<_>>(),
            expected_targets
        );
        assert_eq!(
            fitting_answer.unnamed_boundaries,
            expected_unnamed_boundaries
        );
        assert!(
            fitting_answer
                .arms
                .iter()
                .all(|arm| arm.proof == DispatchProof::Proven
                    && arm.completeness == DispatchCompleteness::Complete),
            "the optional-cache refusal leaves the complete target answer unchanged"
        );
        assert!(
            fitting
                .prepared_source_dispatch
                .read(&memo_attribution(fitting.workspace.analyzer()), |entries| {
                    entries.is_empty()
                })
        );
        assert_eq!(fitting.physical_retained_bytes(), mandatory_bytes);
        assert!(
            fitting
                .artifact_window
                .as_ref()
                .expect("cross-file dispatch retains its mandatory window")
                .overflow()
                .is_none()
        );
        assert!(
            fitting
                .take_diagnostics()
                .iter()
                .all(|diagnostic| diagnostic.code
                    != CodeQueryDiagnosticCode::SemanticBudgetExhausted)
        );
        fitting.release_artifact_window();

        let overflow_limit = mandatory_bytes
            .checked_sub(1)
            .expect("the mandatory cross-file footprint is nonzero");
        assert!(overflow_limit >= root_bytes);
        let overflow_limits = CodeQuerySemanticLimits {
            max_retained_bytes: overflow_limit,
            ..CodeQuerySemanticLimits::default()
        };
        let mut overflowing = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            overflow_limits,
        );
        overflowing.start_artifact_window(caller.clone());
        let overflow_answer = overflowing
            .dispatch_at_source_with_cause(&caller, call_range)
            .0;
        assert_eq!(
            overflow_answer.outcome, "exceeded_budget",
            "one byte below the mandatory footprint is a real semantic failure"
        );
        let Some(SemanticArtifactLeaseError::Capacity(exceeded)) = overflowing
            .artifact_window
            .as_ref()
            .and_then(SemanticArtifactLeaseWindow::overflow)
        else {
            panic!("mandatory cross-file target admission must report typed capacity")
        };
        assert_eq!(exceeded.limit(), overflow_limit);
        assert_eq!(exceeded.attempted(), mandatory_bytes);
        let diagnostics = overflowing.take_diagnostics();
        assert!(diagnostics.iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                && diagnostic
                    .message
                    .contains("semantic artifact leases attempted")
        }));
        assert!(!diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message
                .contains("retained-byte arithmetic overflowed")
        }));
        overflowing.release_artifact_window();
    }

    #[test]
    #[hardwon("#14365: indexing tiny procedure sets cost more than scanning every usage")]
    fn tiny_procedure_sets_keep_linear_range_lookup_work() {
        for procedures in [1, 2] {
            let calls = "    println(1)\n".repeat(32);
            let bodies = (0..procedures)
                .map(|i| format!("func subject{i}() {{\n{calls}}}\n"))
                .collect::<String>();
            let project = InlineTestProject::with_language(Language::Go)
                .file("subject.go", format!("package subject\n{bodies}"))
                .build();
            let workspace = project.workspace_analyzer(AnalyzerConfig::default());
            let file = project.file("subject.go");
            let provider = workspace
                .analyzer()
                .structural_fact_providers()
                .into_iter()
                .find(|p| p.structural_language() == Language::Go)
                .expect("Go provider");
            let facts = provider.structural_facts(&file).expect("source facts");
            let ranges: Vec<_> = facts
                .nodes()
                .iter()
                .filter(|node| node.kind == crate::structural::NormalizedKind::Call)
                .map(|node| node.range)
                .collect();
            assert_eq!(ranges.len(), procedures * 32);
            let mut context =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            let (artifact, _, _) = context.materialize(&file).expect("tiny artifact");
            assert_eq!(artifact.procedures().len(), procedures);
            let cancellation = CancellationToken::new();
            let scan_work: usize = ranges
                .iter()
                .map(|range| {
                    procedures_for_source_ranges(&artifact, &[*range], usize::MAX, &cancellation)
                        .examined
                })
                .sum();
            let before = context.work().traversal_steps;
            let mut visited = 0;
            context
                .visit_procedure_candidates_of_source_ranges(
                    &file,
                    &ranges,
                    facts.source_identity(),
                    0,
                    |_, candidates| {
                        assert_eq!(candidates.len(), 1);
                        visited += 1;
                    },
                )
                .expect("tiny file remains complete");
            assert_eq!(visited, ranges.len());
            assert_eq!(context.work().traversal_steps - before, scan_work as u64);
            eprintln!(
                "#14365 tiny procedure set (procedures={procedures}, usages={visited}, scan work={scan_work})"
            );
        }
    }

    #[test]
    #[hardwon(
        "#14365: optional procedure indexes exceeded resident limits or falsely refused scans"
    )]
    fn procedure_index_reserves_and_refunds_its_live_bytes() {
        assert_eq!(
            ProcedureSourceRangeIndex::reservation_bytes(usize::MAX),
            Err(SemanticArtifactLeaseError::RetainedBytesOverflow)
        );
        let calls = "    sink()\n".repeat(32);
        let extras = (0..16)
            .map(|i| format!("func extra{i}() {{}}\n"))
            .collect::<String>();
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                format!(
                    "package subject\nfunc sink() {{}}\nfunc subject() {{\n{calls}}}\n{extras}"
                ),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let file = project.file("subject.go");
        let provider = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Go)
            .expect("Go provider");
        let facts = provider.structural_facts(&file).expect("source facts");
        let ranges: Vec<_> = facts
            .nodes()
            .iter()
            .filter(|node| node.kind == crate::structural::NormalizedKind::Call)
            .map(|node| node.range)
            .collect();
        assert_eq!(ranges.len(), 32);
        // Preserve the semantic row grant while narrowing physical bytes,
        // as production continuations do. Standalone caps price both pools.
        let parent_semantic = SemanticBudget::default();
        let parent_execution =
            SemanticExecutionBudget::new(CodeQuerySemanticLimits::default().max_materialized_files);
        for windowed in [false, true] {
            let mut calibration =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            if windowed {
                calibration.start_artifact_window(file.clone());
            }
            let (artifact, _, _) = calibration
                .materialize(&file)
                .expect("calibration artifact");
            let base_bytes = calibration.physical_retained_bytes();
            let index_bytes =
                ProcedureSourceRangeIndex::reservation_bytes(artifact.procedures().len())
                    .expect("index footprint fits usize");
            let visitor_bytes =
                std::mem::size_of::<Vec<usize>>() + ranges.len() * std::mem::size_of::<usize>();
            let lookup_bytes = index_bytes + visitor_bytes;
            drop(artifact);
            if windowed {
                calibration.release_artifact_window();
            }
            let mut expected_owners = None;
            for headroom in [lookup_bytes + 1, lookup_bytes, lookup_bytes - 1] {
                let mut context = continuation_context(
                    &workspace,
                    &parent_semantic,
                    &parent_execution,
                    CodeQuerySemanticLimits {
                        max_retained_bytes: base_bytes + headroom,
                        ..Default::default()
                    },
                );
                if windowed {
                    context.start_artifact_window(file.clone());
                }
                let (artifact, _, _) = context.materialize(&file).unwrap_or_else(|error| {
                    panic!("artifact fits before index: windowed={windowed}, base_bytes={base_bytes}, headroom={headroom}, error={error:?}, diagnostics={:?}", context.diagnostics)
                });
                assert_eq!(context.physical_retained_bytes(), base_bytes);
                drop(artifact);
                let mut visited = 0;
                let mut owners = Vec::with_capacity(ranges.len());
                let completed = context.visit_procedure_candidates_of_source_ranges(
                    &file,
                    &ranges,
                    facts.source_identity(),
                    visitor_bytes,
                    |_, candidates| {
                        assert_eq!(candidates.len(), 1);
                        owners.push(candidates[0].id().index());
                        visited += 1;
                    },
                );
                assert_eq!(
                    context.physical_retained_bytes(),
                    base_bytes,
                    "index reservation is refunded after completion or refusal"
                );
                assert!(
                    completed.is_some(),
                    "lookup remains complete: {:?}",
                    context.diagnostics
                );
                assert_eq!(visited, ranges.len());
                assert!(!context.budget_exhausted);
                assert!(!context.take_diagnostics().iter().any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                }));
                assert!(
                    context
                        .artifact_window
                        .as_ref()
                        .is_none_or(|window| window.overflow().is_none())
                );
                if headroom > lookup_bytes {
                    assert_eq!(
                        context.work().retained_bytes,
                        (base_bytes + lookup_bytes) as u64,
                        "the receipt includes live index and visitor storage"
                    );
                    expected_owners = Some(owners);
                } else {
                    assert_eq!(
                        context.work().retained_bytes,
                        base_bytes as u64,
                        "scanning does not allocate the optional index"
                    );
                    assert_eq!(owners, *expected_owners.as_ref().expect("indexed baseline"));
                }
                assert!(
                    context.work().retained_bytes < (base_bytes + headroom) as u64,
                    "optional lookup must not reach the seed-unit whole-query retry threshold"
                );
                // Mandatory acquisition runs only after ranked candidates
                // have been returned and the optional index is gone. A live
                // index would consume this entire grant and latch overflow.
                if let Some(window) = context.artifact_window.as_ref() {
                    let mandatory = window
                        .reserve_other_live_bytes(headroom)
                        .expect("all index headroom is available to mandatory acquisition");
                    assert!(window.overflow().is_none());
                    drop(mandatory);
                }
                if windowed {
                    context.release_artifact_window();
                }
            }
        }
    }

    #[test]
    #[hardwon(
        "#15819: an optional index missing the shared execution budget reported a complete query as exhausted"
    )]
    fn optional_index_miss_on_the_execution_budget_stays_complete() {
        let calls = "    sink()\n".repeat(32);
        let extras = (0..16)
            .map(|i| format!("func extra{i}() {{}}\n"))
            .collect::<String>();
        let project = InlineTestProject::with_language(Language::Go)
            .file(
                "subject.go",
                format!(
                    "package subject\nfunc sink() {{}}\nfunc subject() {{\n{calls}}}\n{extras}"
                ),
            )
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig::default());
        let _scope = crate::analyzer::AnalyzerQueryScope::new(workspace.analyzer());
        let file = project.file("subject.go");
        let provider = workspace
            .analyzer()
            .structural_fact_providers()
            .into_iter()
            .find(|provider| provider.structural_language() == Language::Go)
            .expect("Go provider");
        let facts = provider.structural_facts(&file).expect("source facts");
        let ranges: Vec<_> = facts
            .nodes()
            .iter()
            .filter(|node| node.kind == crate::structural::NormalizedKind::Call)
            .map(|node| node.range)
            .collect();
        assert_eq!(ranges.len(), 32);
        let visitor_bytes =
            std::mem::size_of::<Vec<usize>>() + ranges.len() * std::mem::size_of::<usize>();
        let context_over = |memory: &Arc<ExecutionMemoryBudget>| {
            let mut context =
                SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
            context.active_reservation = MemoryReservation::new(memory.clone());
            context.artifact_leases =
                SemanticArtifactLeaseSet::new_with_memory_budget(usize::MAX, memory.clone())
                    .snapshot()
                    .into_child();
            context
        };
        let calibration_memory = ExecutionMemoryBudget::new(usize::MAX / 2, None);
        let mut calibration = context_over(&calibration_memory);
        let (artifact, _, _) = calibration.materialize(&file).expect("calibration");
        let index_bytes = ProcedureSourceRangeIndex::reservation_bytes(artifact.procedures().len())
            .expect("index footprint fits usize");
        let needed = calibration_memory.local_live_bytes();
        drop(artifact);
        // Room for the artifact and the visitor buffers, but not the index.
        let memory = ExecutionMemoryBudget::new(needed + visitor_bytes + index_bytes / 2, None);
        let mut context = context_over(&memory);
        let (artifact, _, _) = context.materialize(&file).expect("artifact fits");
        drop(artifact);
        let mut visited = 0;
        let completed = context.visit_procedure_candidates_of_source_ranges(
            &file,
            &ranges,
            facts.source_identity(),
            visitor_bytes,
            |_, candidates| {
                assert_eq!(candidates.len(), 1);
                visited += 1;
            },
        );
        assert!(completed.is_some(), "{:?}", context.diagnostics);
        assert_eq!(visited, ranges.len());
        assert!(!context.budget_exhausted);
        assert!(
            context.take_diagnostics().is_empty(),
            "an optional miss reports nothing"
        );
    }

    #[test]
    fn source_call_index_reserves_window_headroom_before_retaining_handle_metadata() {
        assert_eq!(
            SemanticSourceCallIndex::reservation_bytes(usize::MAX),
            Err(SemanticArtifactLeaseError::RetainedBytesOverflow),
            "admission arithmetic overflows before allocating source-call storage"
        );
        let (project, workspace) = source_call_index_workspace();
        let file = project.file("subject.go");
        let mut calibration =
            SemanticQueryContext::new(&workspace, None, CodeQuerySemanticLimits::default());
        calibration.start_artifact_window(file.clone());
        let (artifact, _, _) = calibration
            .materialize(&file)
            .expect("calibration materializes the call-bearing artifact");
        assert!(artifact.work().call_sites >= 32);
        let procedure = artifact
            .procedures()
            .iter()
            .find(|p| !p.call_sites().is_empty())
            .unwrap();
        let id = procedure.id();
        let artifact_and_source_bytes = calibration.physical_retained_bytes();
        let reservation_bytes =
            SemanticSourceCallIndex::reservation_bytes(procedure.call_sites().len())
                .expect("fixture index byte arithmetic fits");
        let index = calibration
            .procedure_source_call_index(&file, &artifact, id)
            .expect("the calibrated source-call index fits");
        let retained_index_bytes = index
            .retained_bytes()
            .expect("fixture retained index byte arithmetic fits");
        assert_eq!(retained_index_bytes, reservation_bytes);
        assert_eq!(
            calibration.physical_retained_bytes(),
            artifact_and_source_bytes + retained_index_bytes
        );
        drop(artifact);
        calibration.release_artifact_window();

        let parent_semantic = SemanticBudget::default();
        let parent_execution =
            SemanticExecutionBudget::new(CodeQuerySemanticLimits::default().max_materialized_files);

        let fitting_limits = CodeQuerySemanticLimits {
            max_retained_bytes: artifact_and_source_bytes + reservation_bytes,
            ..CodeQuerySemanticLimits::default()
        };
        let mut fitting = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            fitting_limits,
        );
        fitting.start_artifact_window(file.clone());
        let (artifact, _, _) = fitting
            .materialize(&file)
            .expect("the artifact and source fit before index construction");
        assert_eq!(fitting.physical_retained_bytes(), artifact_and_source_bytes);
        let empty_id = artifact
            .procedures()
            .iter()
            .find(|procedure| procedure.call_sites().is_empty())
            .expect("fixture includes a call-free procedure")
            .id();
        let empty = fitting
            .procedure_source_call_index(&file, &artifact, empty_id)
            .expect("call-free procedure needs no reservation");
        assert!(empty.candidates.is_empty());
        assert_eq!(fitting.physical_retained_bytes(), artifact_and_source_bytes);
        fitting
            .source_call_indexes
            .read(&memo_attribution(workspace.analyzer()), |indexes| {
                assert!(indexes.is_empty());
            });
        assert!(
            fitting
                .procedure_source_call_index(&file, &artifact, id)
                .is_ok()
        );
        assert_eq!(
            fitting.physical_retained_bytes(),
            artifact_and_source_bytes + retained_index_bytes,
            "the successful reservation becomes retained index metadata"
        );
        drop(artifact);
        fitting.release_artifact_window();
        assert_eq!(
            fitting
                .source_call_indexes
                .read(&memo_attribution(fitting.workspace.analyzer()), |indexes| {
                    indexes.capacity()
                }),
            0
        );
        assert_eq!(fitting.active_retained_bytes, 0);

        let refusing_limit = artifact_and_source_bytes + reservation_bytes - 1;
        let refusing_limits = CodeQuerySemanticLimits {
            max_retained_bytes: refusing_limit,
            ..CodeQuerySemanticLimits::default()
        };
        let mut refusing = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            refusing_limits,
        );
        refusing.start_artifact_window(file.clone());
        let (artifact, _, _) = refusing
            .materialize(&file)
            .expect("the tight window still admits its artifact and source");
        assert_eq!(
            refusing
                .procedure_source_call_index(&file, &artifact, id)
                .err(),
            Some(Incompleteness::Operational(
                DerivationExecutionCause::Budget
            ))
        );
        let Some(SemanticArtifactLeaseError::Capacity(exceeded)) = refusing
            .artifact_window
            .as_ref()
            .and_then(SemanticArtifactLeaseWindow::overflow)
        else {
            panic!("source-call index headroom reports typed capacity exhaustion")
        };
        assert_eq!(exceeded.limit(), refusing_limit);
        assert_eq!(
            exceeded.attempted(),
            artifact_and_source_bytes + reservation_bytes
        );
        assert_eq!(
            refusing.work().retained_bytes,
            saturating_u64(artifact_and_source_bytes),
            "a refused reservation is not reported as live retained memory"
        );
        assert!(refusing.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
        }));
        drop(artifact);
        refusing.release_artifact_window();
    }

    #[test]
    fn source_call_index_evicts_prepared_dispatch_only_for_physical_headroom() {
        let calls = "    target()\n".repeat(32);
        let source =
            format!("package subject\n\nfunc target() {{}}\nfunc caller() {{\n{calls}}}\n");
        let project = InlineTestProject::with_language(Language::Go)
            .file("subject.go", &source)
            .build();
        let workspace = project.workspace_analyzer(AnalyzerConfig {
            parallelism: Some(1),
            ..AnalyzerConfig::default()
        });
        let file = project.file("subject.go");
        let range = dispatch_call_range(&source, source.matches('\n').count());
        let parent_semantic = SemanticBudget::default();
        let parent_execution =
            SemanticExecutionBudget::new(CodeQuerySemanticLimits::default().max_materialized_files);

        let mut calibration = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits::default(),
        );
        calibration.start_artifact_window(file.clone());
        let (artifact, _, _) = calibration
            .materialize(&file)
            .expect("calibration materializes the call-bearing artifact");
        let artifact_and_source_bytes = calibration.physical_retained_bytes();
        let window_bytes = calibration
            .artifact_window
            .as_ref()
            .expect("window")
            .retained_bytes();
        assert_eq!(
            window_bytes + calibration.active_retained_bytes,
            artifact_and_source_bytes
        );
        assert!(calibration.active_retained_bytes > 0);
        let procedure = artifact
            .procedures()
            .iter()
            .find(|procedure| !procedure.call_sites().is_empty())
            .expect("fixture procedure has calls");
        let id = procedure.id();
        let index_bytes = SemanticSourceCallIndex::reservation_bytes(procedure.call_sites().len())
            .expect("fixture index byte arithmetic fits");
        calibration.dispatch_at_source_with_cause(&file, range);
        let prepared_bytes = calibration.prepared_source_dispatch.read(
            &memo_attribution(workspace.analyzer()),
            |entries| {
                let cached = entries
                    .iter()
                    .find(|cached| cached.file == file)
                    .expect("dispatch retains one prepared session");
                assert_eq!(entries.len(), 1);
                cached.retained_bytes
            },
        );
        assert!(prepared_bytes > 0);
        assert_eq!(
            calibration.active_retained_bytes,
            artifact_and_source_bytes - window_bytes + prepared_bytes
        );
        assert_eq!(
            calibration
                .artifact_window
                .as_ref()
                .expect("window")
                .retained_bytes(),
            window_bytes,
            "prepared dispatch bytes stay out of the window lease total and other_live reservation base"
        );
        assert_eq!(
            calibration.physical_retained_bytes(),
            artifact_and_source_bytes + prepared_bytes
        );
        assert!(prepared_bytes > 0);
        assert!(index_bytes > 0);
        drop(artifact);
        calibration.release_artifact_window();

        let keeping_limit = artifact_and_source_bytes + prepared_bytes + index_bytes;
        let mut keeping = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits {
                max_retained_bytes: keeping_limit,
                ..CodeQuerySemanticLimits::default()
            },
        );
        keeping.start_artifact_window(file.clone());
        let (artifact, _, _) = keeping
            .materialize(&file)
            .expect("artifact and source fit beside the dispatch session and index");
        keeping.dispatch_at_source_with_cause(&file, range);
        assert_eq!(
            keeping.physical_retained_bytes(),
            artifact_and_source_bytes + prepared_bytes
        );
        assert_eq!(
            keeping
                .artifact_window
                .as_ref()
                .expect("window")
                .retained_bytes()
                + keeping.active_retained_bytes,
            keeping.physical_retained_bytes()
        );
        assert!(
            keeping
                .procedure_source_call_index(&file, &artifact, id)
                .is_ok()
        );
        assert!(
            keeping
                .prepared_source_dispatch
                .read(&memo_attribution(workspace.analyzer()), |entries| entries
                    .iter()
                    .any(|cached| cached.file == file)),
            "headroom for artifact, source, dispatch, and index keeps the session"
        );
        assert_eq!(
            keeping.physical_retained_bytes(),
            keeping_limit,
            "index metadata is retained beside the dispatch session"
        );
        assert!(keeping.physical_retained_bytes() <= keeping.limits.max_retained_bytes);
        drop(artifact);
        keeping.release_artifact_window();

        // The parsed session is larger than the index, so a cap of
        // artifact+source+index would refuse to cache it. Admit the session
        // first, then narrow the cap. The window's other_live total still
        // excludes those bytes; physical headroom is what must evict them
        // before the index allocation.
        let evicting_limit = artifact_and_source_bytes + index_bytes;
        assert!(artifact_and_source_bytes + prepared_bytes + index_bytes > evicting_limit);
        let mut evicting = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits {
                max_retained_bytes: keeping_limit,
                ..CodeQuerySemanticLimits::default()
            },
        );
        evicting.start_artifact_window(file.clone());
        let (artifact, _, _) = evicting
            .materialize(&file)
            .expect("artifact and source fit before the index");
        evicting.dispatch_at_source_with_cause(&file, range);
        assert_eq!(
            evicting.physical_retained_bytes(),
            artifact_and_source_bytes + prepared_bytes
        );
        evicting.limits.max_retained_bytes = evicting_limit;
        assert!(evicting.physical_retained_bytes() > evicting.limits.max_retained_bytes);
        assert!(
            evicting
                .procedure_source_call_index(&file, &artifact, id)
                .is_ok(),
            "evicting the dispatch session frees physical headroom for the index: {:?}",
            evicting.diagnostics
        );
        assert!(
            evicting
                .prepared_source_dispatch
                .read(&memo_attribution(workspace.analyzer()), |entries| entries
                    .is_empty()),
            "the dispatch session is evicted before the index allocation"
        );
        assert_eq!(evicting.physical_retained_bytes(), evicting_limit);
        assert!(evicting.physical_retained_bytes() <= evicting.limits.max_retained_bytes);
        assert!(
            evicting
                .artifact_window
                .as_ref()
                .and_then(SemanticArtifactLeaseWindow::overflow)
                .is_none()
        );
        drop(artifact);
        evicting.release_artifact_window();
    }

    #[test]
    fn continuation_snapshot_is_restricted_before_provider_observation() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let parent_semantic = SemanticBudget::default();
        let parent_execution = SemanticExecutionBudget::new(1);
        let parent_leases =
            SemanticArtifactLeaseSet::new(CodeQuerySemanticLimits::default().max_retained_bytes);
        let limits = CodeQuerySemanticLimits {
            max_retained_bytes: 1,
            ..CodeQuerySemanticLimits::default()
        };
        let mut context = continuation_context_with_leases(
            &workspace,
            &parent_semantic,
            &parent_execution,
            limits,
            &parent_leases,
        );
        assert_eq!(context.artifact_leases.retained_bytes(), 0);
        context.start_artifact_window(file.clone());
        assert!(context.materialize(&file).is_err());
        assert_eq!(
            context.budget.used(),
            SemanticWork::default(),
            "the restricted source window refuses before the provider performs semantic work"
        );
        assert!(context.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
        }));
        context.release_artifact_window();
        let receipt = context
            .into_receipt()
            .expect("continuation returns work receipt");
        let (_, _, _, artifact_charge) = receipt.into_parts();
        assert!(artifact_charge.is_empty());
    }

    #[test]
    fn narrowed_nonwindowed_continuation_refuses_retained_base_before_provider_work() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut parent_semantic = SemanticBudget::default();
        let parent_execution = SemanticExecutionBudget::new(1);
        let mut parent_leases =
            SemanticArtifactLeaseSet::new(CodeQuerySemanticLimits::default().max_retained_bytes);

        let mut seed = continuation_context_with_leases(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits::default(),
            &parent_leases,
        );
        seed.start_artifact_window(file.clone());
        let materialized = seed
            .materialize(&file)
            .expect("seed window materializes one complete artifact");
        drop(materialized);
        seed.retain_artifact_window_dependencies();
        seed.release_artifact_window();
        let seed_receipt = seed.into_receipt().expect("seed receipt");
        parent_semantic
            .check_child_charge(SemanticWork::default(), seed_receipt.budget_charge())
            .expect("seed work fits the parent");
        let (semantic_charge, execution_before, execution_charge, artifact_charge) =
            seed_receipt.into_parts();
        assert!(parent_execution.can_replay_charge(&execution_before, &execution_charge));
        assert!(parent_execution.replay_charge(&execution_before, &execution_charge));
        parent_semantic
            .apply_child_charge(SemanticWork::default(), semantic_charge)
            .expect("preflighted seed semantic work applies");
        parent_leases
            .try_apply_charge(artifact_charge, 0)
            .expect("seed artifact enters the parent lease set");
        let retained_bytes = parent_leases.retained_bytes();
        assert!(retained_bytes > 1);

        let semantic_before = parent_semantic.used();
        let execution_before = parent_execution.work();
        let narrowed_limits = CodeQuerySemanticLimits {
            max_retained_bytes: retained_bytes - 1,
            ..CodeQuerySemanticLimits::default()
        };
        let mut narrowed = continuation_context_with_leases(
            &workspace,
            &parent_semantic,
            &parent_execution,
            narrowed_limits,
            &parent_leases,
        );
        assert!(
            narrowed.materialize(&file).is_err(),
            "a nonwindowed request refuses an already-over-cap retained base"
        );
        assert_eq!(narrowed.work().materialization_attempts, 0);
        assert_eq!(narrowed.budget.used(), SemanticWork::default());
        assert!(narrowed.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                && diagnostic
                    .message
                    .contains("semantic artifact leases attempted")
        }));

        let narrowed_receipt = narrowed.into_receipt().expect("narrowed receipt");
        let (semantic_charge, execution_snapshot, execution_charge, artifact_charge) =
            narrowed_receipt.into_parts();
        assert!(artifact_charge.is_empty());
        assert!(parent_execution.can_replay_charge(&execution_snapshot, &execution_charge));
        assert!(parent_execution.replay_charge(&execution_snapshot, &execution_charge));
        parent_semantic
            .apply_child_charge(SemanticWork::default(), semantic_charge)
            .expect("zero provider work imports cleanly");
        assert_eq!(parent_semantic.used(), semantic_before);
        assert_eq!(parent_execution.work(), execution_before);
    }

    fn import_context_charge(
        parent_semantic: &mut SemanticBudget,
        parent_execution: &SemanticExecutionBudget,
        context: SemanticQueryContext<'_>,
    ) {
        let receipt = context
            .into_receipt()
            .expect("continuation context returns a one-shot charge");
        parent_semantic
            .check_child_charge(SemanticWork::default(), receipt.budget_charge())
            .expect("exact child work fits the parent");
        let (semantic_charge, execution_before, execution_charge, artifact_charge) =
            receipt.into_parts();
        assert!(artifact_charge.is_empty());
        assert!(parent_execution.replay_charge(&execution_before, &execution_charge));
        parent_semantic
            .apply_child_charge(SemanticWork::default(), semantic_charge)
            .expect("preflighted semantic charge commits");
    }

    #[test]
    fn unsupported_attempts_import_entered_file_identity_and_zero_new_file_refusal() {
        let (project, workspace) = receipt_workspace();
        let first = project.file("first.unsupported");
        let second = project.file("second.unsupported");
        let mut parent_semantic = SemanticBudget::default();
        let parent_execution = SemanticExecutionBudget::new(1);

        let mut first_context = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits::default(),
        );
        assert!(first_context.materialize(&first).is_err());
        let first_work = first_context.work();
        assert_eq!(first_work.materialization_attempts, 1);
        assert_eq!(first_work.unique_materialized_files, 0);
        import_context_charge(&mut parent_semantic, &parent_execution, first_context);
        assert_eq!(parent_execution.work().materialized_files, 1);

        let zero_new_limits = CodeQuerySemanticLimits {
            max_materialized_files: 0,
            ..CodeQuerySemanticLimits::default()
        };
        let mut revisit_context = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            zero_new_limits,
        );
        assert!(revisit_context.materialize(&first).is_err());
        assert_eq!(revisit_context.work().materialization_attempts, 1);
        import_context_charge(&mut parent_semantic, &parent_execution, revisit_context);
        assert_eq!(parent_execution.work().materialized_files, 1);

        let mut refused_context = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            zero_new_limits,
        );
        assert_eq!(
            refused_context.materialize(&second).err(),
            Some(ArtifactUnavailable::BUDGET)
        );
        let refused_work = refused_context.work();
        assert_eq!(refused_work.materialization_attempts, 0);
        assert!(refused_work.budget_exhausted);
        assert!(refused_context.take_diagnostics().iter().any(|diagnostic| {
            diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                && diagnostic.message.contains("file budget")
        }));
        import_context_charge(&mut parent_semantic, &parent_execution, refused_context);
        assert_eq!(parent_execution.work().materialized_files, 1);
        assert!(parent_execution.work().exhausted);
    }

    #[test]
    fn retained_rejection_imports_paid_work_and_identity_without_a_result() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut parent_semantic = SemanticBudget::default();
        let parent_execution = SemanticExecutionBudget::new(1);
        let retained_rejecting_limits = CodeQuerySemanticLimits {
            max_retained_bytes: 1,
            ..CodeQuerySemanticLimits::default()
        };

        let mut rejected_context = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            retained_rejecting_limits,
        );
        assert!(rejected_context.materialize(&file).is_err());
        let rejected_work = rejected_context.work();
        assert_eq!(rejected_work.materialization_attempts, 1);
        assert_eq!(rejected_work.unique_materialized_files, 0);
        assert!(rejected_work.procedures > 0);
        assert!(
            rejected_context
                .take_diagnostics()
                .iter()
                .any(|diagnostic| {
                    diagnostic.code == CodeQueryDiagnosticCode::SemanticBudgetExhausted
                        && diagnostic.message.contains("retained-artifact byte budget")
                })
        );
        import_context_charge(&mut parent_semantic, &parent_execution, rejected_context);
        assert!(parent_semantic.used().procedures > 0);
        assert_eq!(parent_execution.work().materialized_files, 1);

        let revisit_limits = CodeQuerySemanticLimits {
            max_materialized_files: 0,
            ..CodeQuerySemanticLimits::default()
        };
        let mut revisit_context = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            revisit_limits,
        );
        assert!(revisit_context.materialize(&file).is_ok());
        let revisit_work = revisit_context.work();
        assert_eq!(revisit_work.procedures, 0);
        assert_eq!(revisit_work.nested_entries, 1);
        import_context_charge(&mut parent_semantic, &parent_execution, revisit_context);
        assert_eq!(parent_execution.work().materialized_files, 1);
    }

    #[test]
    fn promoted_artifact_is_a_physical_parent_lease_not_an_additive_window_charge() {
        let (project, workspace) = receipt_workspace();
        let file = project.file("subject.go");
        let mut parent_semantic = SemanticBudget::default();
        let parent_execution = SemanticExecutionBudget::new(1);

        let calibration_leases =
            SemanticArtifactLeaseSet::new(CodeQuerySemanticLimits::default().max_retained_bytes);
        let mut calibration = continuation_context_with_leases(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits::default(),
            &calibration_leases,
        );
        calibration.start_artifact_window(file.clone());
        let calibration_artifact = calibration
            .materialize(&file)
            .expect("calibration selector materializes its semantic artifact")
            .0;
        let retained_cap = usize::try_from(calibration.work().retained_bytes)
            .expect("fixture retained bytes fit usize");
        assert!(retained_cap > 0);
        calibration.retain_artifact_window_dependencies();
        calibration.release_artifact_window();
        let calibration_receipt = calibration.into_receipt().expect("calibration receipt");
        let (_, _, _, calibration_charge) = calibration_receipt.into_parts();
        assert_eq!(calibration_charge.len(), 1);
        drop(calibration_charge);
        drop(calibration_artifact);

        let limits = CodeQuerySemanticLimits {
            max_retained_bytes: retained_cap,
            ..CodeQuerySemanticLimits::default()
        };
        let mut parent_leases = SemanticArtifactLeaseSet::new(retained_cap);
        let mut first = continuation_context_with_leases(
            &workspace,
            &parent_semantic,
            &parent_execution,
            limits,
            &parent_leases,
        );
        first.start_artifact_window(file.clone());
        let first_artifact = first
            .materialize(&file)
            .expect("first selector fits the calibrated physical cap")
            .0;
        assert_eq!(
            first.work().retained_bytes,
            u64::try_from(retained_cap).expect("fixture retained bytes fit u64")
        );
        first.retain_artifact_window_dependencies();
        first.release_artifact_window();
        let receipt = first.into_receipt().expect("first selector receipt");
        parent_semantic
            .check_child_charge(SemanticWork::default(), receipt.budget_charge())
            .expect("first selector work fits");
        let (semantic_charge, execution_before, execution_charge, artifact_charge) =
            receipt.into_parts();
        assert_eq!(artifact_charge.len(), 1);
        assert!(parent_execution.can_replay_charge(&execution_before, &execution_charge));
        assert!(parent_execution.replay_charge(&execution_before, &execution_charge));
        parent_semantic
            .apply_child_charge(SemanticWork::default(), semantic_charge)
            .expect("first selector charge was preflighted");
        parent_leases
            .try_apply_charge(artifact_charge, 0)
            .expect("first selector leases fit their calibrated physical cap");
        {
            let snapshot = parent_leases.snapshot();
            assert!(snapshot.contains_exact(&first_artifact));
        }

        let revisit_limits = CodeQuerySemanticLimits {
            max_materialized_files: 0,
            max_retained_bytes: retained_cap,
            ..CodeQuerySemanticLimits::default()
        };
        for ordinal in 0..2 {
            let before = parent_semantic.used();
            let mut revisit = continuation_context_with_leases(
                &workspace,
                &parent_semantic,
                &parent_execution,
                revisit_limits,
                &parent_leases,
            );
            revisit.start_artifact_window(file.clone());
            let revisited_artifact = revisit
                .materialize(&file)
                .unwrap_or_else(|_| panic!("overlapping selector {ordinal} fits one physical cap"))
                .0;
            assert!(Arc::ptr_eq(&revisited_artifact, &first_artifact));
            assert_eq!(
                revisit.work().retained_bytes,
                u64::try_from(retained_cap).expect("fixture retained bytes fit u64")
            );
            revisit.retain_artifact_window_dependencies();
            revisit.release_artifact_window();
            let receipt = revisit.into_receipt().expect("revisit receipt");
            let (semantic_charge, execution_before, execution_charge, new_charge) =
                receipt.into_parts();
            assert!(
                new_charge.is_empty(),
                "the pinned Arc is not promoted twice"
            );
            assert!(parent_execution.can_replay_charge(&execution_before, &execution_charge));
            assert!(parent_execution.replay_charge(&execution_before, &execution_charge));
            parent_semantic
                .apply_child_charge(SemanticWork::default(), semantic_charge)
                .expect("repeat work remains additively bounded");
            let after = parent_semantic.used();
            for dimension in SemanticBudgetDimension::ALL {
                let expected = before.get(dimension).saturating_add(usize::from(
                    dimension == SemanticBudgetDimension::NestedEntries,
                ));
                assert_eq!(after.get(dimension), expected, "{dimension:?}");
            }
            assert_eq!(parent_execution.work().materialized_files, 1);
        }
    }

    #[test]
    fn traversal_telemetry_replays_without_refusal() {
        let (_project, workspace) = receipt_workspace();
        let mut parent_semantic = SemanticBudget::uniform(1).unwrap();
        let parent_execution = SemanticExecutionBudget::new(1);
        let mut context = continuation_context(
            &workspace,
            &parent_semantic,
            &parent_execution,
            CodeQuerySemanticLimits::default(),
        );
        context.traversal_steps = 2_000_000;
        import_context_charge(&mut parent_semantic, &parent_execution, context);
        assert_eq!(parent_execution.work().traversal_steps, 2_000_000);
        assert!(!parent_execution.work().exhausted);
        assert!(parent_semantic.first_refusal().is_none());
    }

    fn parallel_edge_artifact(reverse_edges: bool) -> Arc<SemanticArtifact> {
        let key = SemanticArtifactKey::new(
            WorkspaceMountId::hash_bytes(b"test mount"),
            WorkspaceRelativePath::new("src/Test.java").expect("valid test path"),
            SemanticLanguage::Standard(Language::Java),
            SourceRevision::Disk {
                content: ContentIdentity::hash_bytes(b"class Test {}"),
            },
            AdapterSemanticsVersion::hash_bytes("test-java", b"adapter")
                .expect("non-empty adapter version"),
            SemanticIrVersion::hash_bytes(b"semantic-ir-test"),
            ConfigurationFingerprint::hash_bytes(b"configuration"),
            DependencyFingerprint::hash_bytes(b"dependencies"),
        );
        let procedure_anchor = source_anchor(1, 2, 0);
        let declaration = DeclarationLocator::new(vec![
            DeclarationSegment::named(
                DeclarationSegmentKind::File,
                "Test.java",
                source_anchor(0, 1, 0),
                0,
            )
            .expect("valid file segment"),
            DeclarationSegment::named(
                DeclarationSegmentKind::Function,
                "target",
                procedure_anchor,
                0,
            )
            .expect("valid procedure segment"),
        ])
        .expect("non-empty declaration");
        let locator = SemanticLocator::new(
            key.mount(),
            key.path().clone(),
            key.language(),
            declaration,
            SemanticRole::Procedure,
            procedure_anchor,
        );
        let source = SourceMappingId::new(0);
        let evidence = EvidenceId::new(0);
        let mut procedure = ProcedureSemanticsParts::new(
            ProcedureId::new(0),
            locator.clone(),
            ProcedureKind::Function,
            source,
            evidence,
            ProcedureSemanticsParts::may_replace_properties(),
        );
        procedure.source_mappings.extend([
            SourceMapping {
                id: source,
                locator: locator.clone(),
                kind: SourceMappingKind::Exact,
                ast_identity: None,
            },
            SourceMapping {
                id: SourceMappingId::new(1),
                locator,
                kind: SourceMappingKind::Exact,
                ast_identity: None,
            },
        ]);
        procedure.evidence_rows.extend([
            Evidence {
                id: evidence,
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: Box::new([source]),
            },
            Evidence {
                id: EvidenceId::new(1),
                proof: ProofStatus::Proven,
                completeness: EvidenceCompleteness::Complete,
                sources: Box::new([SourceMappingId::new(1)]),
            },
        ]);

        let entry = ProgramPointId::new(0);
        let normal_exit = ProgramPointId::new(1);
        let exceptional_exit = ProgramPointId::new(2);
        let ordinary_first = ProgramPointId::new(3);
        let ordinary_second = ProgramPointId::new(4);
        procedure.blocks.push(BasicBlock {
            id: BlockId::new(0),
            points: Box::new([
                entry,
                ordinary_first,
                ordinary_second,
                normal_exit,
                exceptional_exit,
            ]),
            source,
            evidence,
        });
        procedure.points.extend([
            ProgramPoint {
                id: entry,
                block: BlockId::new(0),
                events: Box::new([SemanticEvent::new(
                    crate::analyzer::semantic::SemanticEffect::Entry,
                    source,
                    evidence,
                )]),
                source,
                evidence,
            },
            ProgramPoint {
                id: normal_exit,
                block: BlockId::new(0),
                events: Box::new([SemanticEvent::new(
                    crate::analyzer::semantic::SemanticEffect::NormalExit,
                    source,
                    evidence,
                )]),
                source,
                evidence,
            },
            ProgramPoint {
                id: exceptional_exit,
                block: BlockId::new(0),
                events: Box::new([SemanticEvent::new(
                    crate::analyzer::semantic::SemanticEffect::ExceptionalExit,
                    source,
                    evidence,
                )]),
                source,
                evidence,
            },
            ProgramPoint {
                id: ordinary_first,
                block: BlockId::new(0),
                events: Box::new([]),
                source,
                evidence,
            },
            ProgramPoint {
                id: ordinary_second,
                block: BlockId::new(0),
                events: Box::new([]),
                source,
                evidence,
            },
        ]);
        procedure.control_edges.extend([
            ControlEdge {
                source_point: entry,
                target_point: ordinary_first,
                kind: ControlEdgeKind::Normal,
                source,
                evidence,
            },
            ControlEdge {
                source_point: entry,
                target_point: ordinary_first,
                kind: ControlEdgeKind::Normal,
                source: SourceMappingId::new(1),
                evidence: EvidenceId::new(1),
            },
            ControlEdge {
                source_point: entry,
                target_point: exceptional_exit,
                kind: ControlEdgeKind::Exceptional,
                source,
                evidence,
            },
            ControlEdge {
                source_point: ordinary_first,
                target_point: ordinary_second,
                kind: ControlEdgeKind::Normal,
                source,
                evidence,
            },
            ControlEdge {
                source_point: ordinary_second,
                target_point: normal_exit,
                kind: ControlEdgeKind::Normal,
                source,
                evidence,
            },
        ]);
        if reverse_edges {
            procedure.control_edges.reverse();
        }

        let capabilities = SemanticCapabilities::builder()
            .complete(SemanticCapability::Procedures)
            .complete(SemanticCapability::EntryBoundary)
            .complete(SemanticCapability::NormalExitBoundary)
            .complete(SemanticCapability::ExceptionalExitBoundary)
            .complete(SemanticCapability::BasicBlocks)
            .complete(SemanticCapability::ProgramPoints)
            .complete(SemanticCapability::NormalControlFlow)
            .complete(SemanticCapability::ExceptionalControlFlow)
            .build();
        Arc::new(
            SemanticArtifact::try_new(key, capabilities, vec![procedure])
                .expect("parallel edges with distinct provenance are valid"),
        )
    }

    #[test]
    fn parallel_control_edges_have_distinct_public_wire_ids() {
        let artifact = parallel_edge_artifact(false);
        let procedure = artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("test procedure exists");
        let first = procedure
            .control_edge_handle(ControlEdgeId::new(0))
            .expect("first parallel edge exists");
        let second = procedure
            .control_edge_handle(ControlEdgeId::new(1))
            .expect("second parallel edge exists");

        assert_ne!(
            control_edge_wire_id(&first),
            control_edge_wire_id(&second),
            "valid parallel edges must not collide on the public wire"
        );

        let reversed = parallel_edge_artifact(true);
        let reversed_procedure = reversed
            .procedure_handle(ProcedureId::new(0))
            .expect("reordered test procedure exists");
        let mut original_ids = (0..5)
            .map(|id| {
                control_edge_wire_id(
                    &procedure
                        .control_edge_handle(ControlEdgeId::new(id))
                        .expect("original edge exists"),
                )
            })
            .collect::<Vec<_>>();
        let mut reordered_ids = (0..5)
            .map(|id| {
                control_edge_wire_id(
                    &reversed_procedure
                        .control_edge_handle(ControlEdgeId::new(id))
                        .expect("reordered edge exists"),
                )
            })
            .collect::<Vec<_>>();
        original_ids.sort_unstable();
        reordered_ids.sort_unstable();
        assert_eq!(
            original_ids, reordered_ids,
            "edge storage order must not affect public identities"
        );
    }

    #[test]
    fn ordinary_points_with_identical_public_metadata_have_distinct_wire_ids() {
        let artifact = parallel_edge_artifact(false);
        let procedure = artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("test procedure exists");
        let first = procedure
            .point_handle(ProgramPointId::new(3))
            .expect("first ordinary point exists");
        let second = procedure
            .point_handle(ProgramPointId::new(4))
            .expect("second ordinary point exists");

        assert_ne!(
            program_point_wire_id(&first),
            program_point_wire_id(&second),
            "valid ordinary points that share source and evidence rows must not collide"
        );
    }

    #[test]
    fn deferred_dispatch_boundary_weakens_only_unestablished_arm_timing() {
        let artifact = parallel_edge_artifact(false);
        let target = artifact
            .procedure_handle(ProcedureId::new(0))
            .expect("test procedure exists")
            .semantics()
            .locator()
            .clone();
        let deferred = DispatchBoundaryKind::Deferred {
            target,
            kind: DeferredInvocationKind::Async,
        };

        assert_eq!(
            dispatch_arm_execution_timing(ExecutionTiming::SameEvaluation, Some(&deferred)),
            ExecutionTiming::Unknown,
            "an ordinary call does not establish when a deferred target body runs"
        );
        assert_eq!(
            dispatch_arm_execution_timing(ExecutionTiming::DifferentTask, Some(&deferred)),
            ExecutionTiming::DifferentTask,
            "an explicit spawn independently establishes a different task"
        );
        assert_eq!(
            dispatch_arm_execution_timing(ExecutionTiming::SameEvaluation, None),
            ExecutionTiming::SameEvaluation,
            "an ordinary materialized arm retains the source call timing"
        );
    }
}

/// #12968: the handle-free answer of one argument-classes question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ArgumentClassesAnswer {
    pub(super) callee: brokk_bifrost_analysis::analyzer::semantic::DurableProcedureKey,
    pub(super) classes: Vec<(u32, crate::analyzer::semantic::ArgumentClass)>,
}

pub use brokk_bifrost_rql_api::structural::search::root_allotment::semantic_budget_limits;

fn source_dispatch_available_mut<T>(outcome: &mut SemanticOutcome<T>) -> Option<&mut T> {
    match outcome {
        SemanticOutcome::Complete { value, .. } => Some(value),
        SemanticOutcome::Ambiguous { candidates, .. } => Some(candidates),
        SemanticOutcome::Unknown { partial, .. }
        | SemanticOutcome::Unsupported { partial, .. }
        | SemanticOutcome::ExceededBudget { partial, .. }
        | SemanticOutcome::Cancelled { partial, .. } => partial.as_mut(),
        SemanticOutcome::Unproven { partial, .. } => Some(partial),
    }
}

// Outer stops describe the whole range and outrank retained observations.
fn dispatch_outcome_cause<T>(
    outcome: &SemanticOutcome<T>,
    boundary_cause: Option<DerivationExecutionCause>,
    truncated: bool,
) -> Option<DerivationExecutionCause> {
    match outcome {
        SemanticOutcome::Cancelled { .. } => Some(DerivationExecutionCause::Cancelled),
        SemanticOutcome::ExceededBudget { .. } => Some(DerivationExecutionCause::Budget),
        _ => boundary_cause.or(truncated.then_some(DerivationExecutionCause::Budget)),
    }
}

fn source_dispatch_outcome_cause(
    outcome: &SemanticOutcome<crate::analyzer::semantic::workspace_oracle::SourceDispatchResult>,
) -> Option<DerivationExecutionCause> {
    let result = outcome.available_value();
    dispatch_outcome_cause(
        outcome,
        result.and_then(source_dispatch_execution_cause),
        result.is_some_and(|value| value.coverage().is_truncated()),
    )
}

fn source_dispatch_execution_cause(
    result: &crate::analyzer::semantic::workspace_oracle::SourceDispatchResult,
) -> Option<DerivationExecutionCause> {
    result
        .observations()
        .iter()
        .flat_map(|observation| observation.dispatch().boundaries())
        .filter_map(|boundary| {
            boundary
                .partial_cause
                .and_then(crate::analyzer::semantic::DispatchBoundaryPartialCause::execution_cause)
        })
        .min()
}

fn dispatch_execution_diagnostic_code(cause: DerivationExecutionCause) -> CodeQueryDiagnosticCode {
    match cause {
        DerivationExecutionCause::Budget => CodeQueryDiagnosticCode::SemanticBudgetExhausted,
        DerivationExecutionCause::Cancelled => CodeQueryDiagnosticCode::Cancelled,
        DerivationExecutionCause::Provider | DerivationExecutionCause::Snapshot => {
            CodeQueryDiagnosticCode::SemanticProviderFailed
        }
    }
}
